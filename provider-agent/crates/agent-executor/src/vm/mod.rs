//! ADR-033: the VM execution backend, parallel to (never replacing)
//! `ContainerEngine`/`DockerExecutor` above -- per the ADR's own explicit
//! architecture decision (§3), `ContainerEngine`/`BollardEngine` are left
//! completely untouched by this module. `VmEngine` mirrors
//! `ContainerEngine`'s shape (`create`/`start`/`stop`/`inspect`/
//! `remove`); `VmExecutor` mirrors `DockerExecutor`'s responsibilities
//! (capacity reservation, durable local state, crash recovery, lease
//! expiry) by reusing the *same* `agent-core::local_state::LocalState`
//! machinery, not a parallel storage mechanism.
//!
//! **Deliberately not wired into `agent-api::Executor`/the gRPC surface
//! in this PR.** ADR-033 §8/§9 explicitly defers "the exact `.proto`
//! changes (a `DeployRequest` runtime-selector field, a `VmSpec`
//! message...)" to the implementing PR as a decision still to be made,
//! not a foregone wire shape -- inventing that wire format here, without
//! a Control-Plane-side consumer or scheduler awareness of
//! `virtualization_capable` (also explicitly out of this PR's scope, see
//! the PR description), would be exactly the kind of unreviewed
//! trust-boundary expansion this repository's own `AGENTS.md` warns
//! against. `VmDeployRequest` below is this crate's own internal
//! request shape, deliberately not `agent_api::proto::DeployRequest` --
//! the next PR's job is threading a real wire request through to it.

/// refuses to start the VM backend under settings other than the ones its VMs were started
/// under, while one of them still holds capacity (it may still run). With no such VM, the new
/// settings are recorded.
fn effective_vm_settings(
    state: &LocalState,
    settings: &ExecutorSettings,
) -> Result<ExecutorSettings, ExecutorError> {
    let wanted = agent_core::local_state::VmSettingsRecord {
        id_range: settings.vm_id_range.clone(),
        subnet: settings.vm_subnet.clone(),
        sockets_dir: settings.vm_sockets_dir.display().to_string(),
    };
    let recording = |error: LocalStateError| {
        ExecutorError::Engine(format!("recording the VM settings: {error}"))
    };
    let stored = state
        .vm_settings()
        .map_err(|error| ExecutorError::Engine(format!("reading the VM settings: {error}")))?;
    match stored {
        None => {
            state.store_vm_settings(&wanted).map_err(recording)?;
            Ok(settings.clone())
        }
        Some(stored) if stored == wanted => Ok(settings.clone()),
        Some(stored) => {
            let holding =
                vms_holding_capacity(state, &settings.vm_sockets_dir).map_err(|error| {
                    ExecutorError::Engine(format!("reading the VM records: {error}"))
                })?;
            if holding.is_empty() {
                state.store_vm_settings(&wanted).map_err(recording)?;
                return Ok(settings.clone());
            }
            // the VMs that run keep the settings they were started with; the Agent goes on with
            // the recorded ones and says so at each start, until no VM is left.
            error!(
                ?holding,
                "the VM settings in the configuration differ from the ones these VMs run under; the recorded settings are used until they are stopped"
            );
            let mut effective = settings.clone();
            effective.vm_id_range = stored.id_range;
            effective.vm_subnet = stored.subnet;
            effective.vm_sockets_dir = PathBuf::from(stored.sockets_dir);
            Ok(effective)
        }
    }
}

/// the workloads of VMs that still hold capacity (they may run), by workload id. The Agent
/// with the VM option off refuses to start while there are any: nothing else would stop them.
/// A Failed record without a handle holds only while a name file says a VMM may run under its
/// key; a deploy that failed before any VM existed holds nothing.
pub fn vms_holding_capacity(
    state: &LocalState,
    sockets_dir: &std::path::Path,
) -> Result<Vec<String>, LocalStateError> {
    // The folder a VM was created in is the recorded one; the configured folder is only the
    // answer while nothing is recorded. A name file left in the recorded folder still holds.
    let recorded = state.vm_settings()?;
    let sockets_dir = match &recorded {
        Some(stored) => std::path::PathBuf::from(&stored.sockets_dir),
        None => sockets_dir.to_path_buf(),
    };
    let sockets_dir = sockets_dir.as_path();
    let mut held = Vec::new();
    for record in state.workloads()? {
        // every VM record that is not Stopped counts (room and disk): a Failed one may still
        // run its VMM or keep its disk until its term.
        if record.runtime != WorkloadRuntime::Vm || record.phase == WorkloadPhase::Stopped {
            continue;
        }
        if record.phase == WorkloadPhase::Failed && record.vm_handle.is_none() {
            let key = handle_for_workload(&record.workload_id);
            // An unreadable name file counts as held: a VMM may still run under the key.
            let named = cloud_hypervisor::name_file(sockets_dir, &key)
                .try_exists()
                .unwrap_or(true);
            if !named {
                continue;
            }
        }
        held.push(record.workload_id);
    }
    Ok(held)
}

pub mod cloud_hypervisor;
pub mod disk;
pub mod firewall;
pub mod ids;
pub mod image;
pub mod network;
pub mod seed;
pub mod tap;
pub mod usage;

use crate::usage_meter;
use crate::ExecutorError;
use crate::WorkloadBandwidth;
use agent_api::proto::{get_workload_status_response::State, DeployRequest};
use agent_api::{Executor, UsageSample, WorkloadStatus};
use agent_core::local_state::{
    LocalState, LocalStateError, Reservation, WorkloadPhase, WorkloadRecord, WorkloadRuntime,
};
use agent_core::ExecutorSettings;
use async_trait::async_trait;
use image::ImageFetcher;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSpec {
    pub name: String,
    pub vcpus: u32,
    pub memory_mb: i64,
    pub image_path: PathBuf,
    /// Empty means "use the engine's own configured default firmware" --
    /// see `CloudHypervisorEngine::create`. No per-workload firmware
    /// override exists on the wire yet; this field exists so the engine
    /// itself stays free of that policy decision.
    pub firmware_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmObservation {
    pub running: bool,
    pub status: String,
}

/// ADR-033 §3: shaped analogously to `ContainerEngine`
/// (`create`/`start`/`stop`/`inspect`/`remove`), including its
/// `bandwidth`/`rate_limit` pair (ADR-033 §5 / issue #176 point 1) --
/// backed by a tap device (`vm::tap`) rather than a container's veth
/// pair, which is why these are separate methods on this trait instead
/// of `ContainerEngine`'s existing ones: the *mechanism* is genuinely
/// different (a VM attaches via a tap device Cloud Hypervisor's `net`
/// config opens by name, not a veth pair the Docker network driver
/// creates), even though the *shape* of the guarantee -- per-workload
/// cumulative counters, a `tc`-enforced egress ceiling -- is identical.
#[async_trait]
pub trait VmEngine: Send + Sync {
    /// Creates (but does not boot) the VM described by `spec`, returning
    /// an opaque handle -- in practice the Cloud Hypervisor API-socket
    /// path, matching ADR-033 §6's "VM UUID / Cloud Hypervisor
    /// API-socket path" language for `WorkloadRecord.vm_handle`.
    async fn create(&self, spec: &VmSpec) -> Result<String, ExecutorError>;
    async fn start(&self, handle: &str) -> Result<(), ExecutorError>;
    async fn stop(&self, handle: &str) -> Result<(), ExecutorError>;
    async fn inspect(&self, handle: &str) -> Result<VmObservation, ExecutorError>;
    async fn remove(&self, handle: &str) -> Result<(), ExecutorError>;
    /// Kills the VM's VMM and every process of its uid, and keeps what the VM leaves behind: its
    /// folder, its slot and its tap. For a VM whose data must stay but whose shutdown does not answer.
    async fn kill(&self, handle: &str) -> Result<(), ExecutorError>;
    /// ADR-033 §5: this workload's cumulative bandwidth counters, read
    /// from its tap device -- the VM equivalent of
    /// `ContainerEngine::bandwidth`. See
    /// `bandwidth::read_bandwidth_for_interface` for the exact mechanism.
    async fn bandwidth(&self, handle: &str) -> Result<WorkloadBandwidth, ExecutorError>;
    /// The host-side reading of this VM's VMM process (CPU ticks and start time), for metering.
    /// `None` when the process cannot be found, or more than one fits: the counter is then left
    /// out, never shown as zero. See `usage::find_vmm`.
    async fn vmm_reading(&self, _handle: &str) -> Result<Option<usage::VmmReading>, ExecutorError> {
        Ok(None)
    }
    /// ADR-033 §5: applies this workload's reserved egress rate as a
    /// host-side `tc` ceiling against its tap device -- the VM equivalent
    /// of `ContainerEngine::rate_limit`. Callers must only invoke this
    /// when `egress_mbps > 0` (see `RateLimiter::apply_to_interface`'s
    /// doc comment) -- `VmExecutor::apply_rate_limit_if_needed` is the
    /// single call site and already guards on that, mirroring
    /// `DockerExecutor::apply_rate_limit_if_needed` exactly.
    async fn rate_limit(&self, handle: &str, egress_mbps: i32) -> Result<(), ExecutorError>;
}

/// This crate's own internal VM deploy request shape -- see this
/// module's top doc comment for why it is not (yet) a proto message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmDeployRequest {
    pub workload_id: String,
    pub lease_id: String,
    pub vcpus: u32,
    pub memory_mb: i64,
    /// ADR-033 §4: required, HTTPS only, matching the image-handling
    /// discipline `deployment()`'s Docker-side validation already
    /// enforces for `lease_end` (required, not optional).
    pub vm_image_url: String,
    /// Required, exactly 64 lowercase hex characters -- see
    /// `image::validate_sha256_hex`.
    pub vm_image_sha256: String,
    /// Unix seconds. Required, matching `DeployRequest.lease_end`'s
    /// existing "required, not optional" precedent (ADR-028 §3).
    pub lease_end: i64,
    /// ADR-025 §3 / ADR-033 §5: the workload's reserved egress rate,
    /// Mbps -- the VM analog of `ContainerSpec::egress_mbps`. 0 means "no
    /// bandwidth requirement declared", the same convention the Docker
    /// path uses; validated against the same shared
    /// `ExecutorSettings::max_egress_mbps` policy ceiling `deployment()`
    /// already enforces for container workloads (see `validate`).
    pub egress_mbps: i32,
}

/// the handle a VM of this workload has, from the workload id alone: the VM key of its name.
/// For tests of the router: the name file a VM under this workload's key would leave in `root`.
#[cfg(test)]
pub(crate) fn write_name_file_for_tests(root: &std::path::Path, workload_id: &str) {
    std::fs::create_dir_all(root).expect("the VM folder");
    std::fs::write(
        cloud_hypervisor::name_file(root, &handle_for_workload(workload_id)),
        format!("openinfra-{workload_id}"),
    )
    .expect("name file");
}

/// Whether the name file of this workload's VM is there under the VM folder. A file that cannot be
/// read is an error: a VMM may run under that key. Used where no VM executor is bound.
pub(crate) fn name_file_of_workload_present(
    root: &std::path::Path,
    workload_id: &str,
) -> std::io::Result<bool> {
    let key = handle_for_workload(workload_id);
    match std::fs::metadata(cloud_hypervisor::name_file(root, &key)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// The operation lock of a LocalState: every VM executor on the same state takes the same lock.
fn lock_for_state(state: &Arc<LocalState>) -> Arc<Mutex<()>> {
    type Registry = std::sync::Mutex<Vec<(std::sync::Weak<LocalState>, Arc<Mutex<()>>)>>;
    static LOCKS: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    let locks = LOCKS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let mut locks = locks.lock().expect("operation locks");
    locks.retain(|(weak, _)| weak.strong_count() > 0);
    if let Some((_, lock)) = locks
        .iter()
        .find(|(weak, _)| weak.upgrade().is_some_and(|held| Arc::ptr_eq(&held, state)))
    {
        return Arc::clone(lock);
    }
    let lock = Arc::new(Mutex::new(()));
    locks.push((Arc::downgrade(state), Arc::clone(&lock)));
    lock
}

fn handle_for_workload(workload_id: &str) -> String {
    cloud_hypervisor::vm_key(&format!("openinfra-{workload_id}"))
}

/// The disk promised to one download under way; released when dropped.
struct DownloadPromise {
    promised: Arc<std::sync::Mutex<u64>>,
    bytes: u64,
}

impl Drop for DownloadPromise {
    fn drop(&mut self) {
        *self.promised.lock().expect("promised bytes") -= self.bytes;
    }
}

pub struct VmExecutor {
    engine: Arc<dyn VmEngine>,
    state: Arc<LocalState>,
    settings: ExecutorSettings,
    image_fetcher: Arc<dyn ImageFetcher>,
    /// One lock per LocalState, shared by every VM executor on it: a full start that
    /// replaces the stop-only executor cannot run beside it.
    operation_lock: Arc<Mutex<()>>,
    /// Bytes promised to the downloads under way, each one the VM disk limit.
    promised_bytes: Arc<std::sync::Mutex<u64>>,
    /// Tests only: a download's promise in place of the real one, so the tests run on a small disk.
    #[cfg(test)]
    test_reservation: Option<u64>,
    /// false when the VM option is off and VMs are left: the executor stops them and ends
    /// their leases, and refuses every new VM.
    accepts_new: bool,
    /// The isolation table is looked at on every lease pass, with the runner and the range
    /// this executor was started with. None in tests that build an executor directly.
    isolation: Option<IsolationWatch>,
    /// Per-workload meters for the VM's CPU and egress (ADR-078), as the container path keeps them.
    usage_meters: std::sync::Mutex<std::collections::HashMap<String, usage_meter::UsageMeter>>,
    network_meters: std::sync::Mutex<std::collections::HashMap<String, usage_meter::NetworkMeter>>,
    /// The VMM start time last read for each workload: a different start time is a new process,
    /// so its CPU counter starts again and its meter starts a new baseline.
    vmm_starts: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    /// The memory and disk integrals per VM (ADR-078 Amendment 3). Not in `usage_meters`: a missed
    /// reading ends their span, while the CPU counter still catches up.
    vm_sizes: std::sync::Mutex<std::collections::HashMap<String, VmSizeMeter>>,
    /// Maps the caller's time to the clock the meters use. Production reads the monotonic clock,
    /// so a wall-clock change bills nothing; tests map the time they pass in.
    usage_clock: Arc<dyn Fn(u64) -> u64 + Send + Sync>,
    /// The lease's ordered storage, read finalized from the chain (ADR-078 Amendment 3). None
    /// when this Agent has no chain reader: then no disk is billed and no size is refused.
    ordered: Option<Arc<dyn OrderedStorage>>,
    /// One sample at a time per workload, as the container path: two readings applied out of order
    /// would count the same time twice.
    sampling: std::sync::Mutex<std::collections::HashMap<String, Arc<Mutex<()>>>>,
}

/// Running memory and disk integrals of one VM, from one running reading to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VmSizeMeter {
    /// The VMM both ends of a span must share.
    start_ticks: u64,
    sampled_at: u64,
    memory_byte_seconds: u128,
    billed_mb_seconds: u128,
    disk_byte_seconds: u128,
    billed_gb_seconds: u128,
}

/// Records one running reading and returns the whole MB-seconds and GB-seconds its span adds.
/// Without a previous running reading of the same VMM, it only sets the baseline.
fn observe_sizes(
    previous: Option<VmSizeMeter>,
    start_ticks: u64,
    at: u64,
    memory_bytes: u64,
    disk_bytes: u64,
) -> (VmSizeMeter, u64, u64) {
    let Some(prev) = previous.filter(|prev| prev.start_ticks == start_ticks) else {
        let baseline = VmSizeMeter {
            start_ticks,
            sampled_at: at,
            memory_byte_seconds: 0,
            billed_mb_seconds: 0,
            disk_byte_seconds: 0,
            billed_gb_seconds: 0,
        };
        return (baseline, 0, 0);
    };
    let span = u128::from(at.saturating_sub(prev.sampled_at));
    let add =
        |total: u128, bytes: u64| total.saturating_add(u128::from(bytes).saturating_mul(span));
    let memory_byte_seconds = add(prev.memory_byte_seconds, memory_bytes);
    let disk_byte_seconds = add(prev.disk_byte_seconds, disk_bytes);
    let billed_mb_seconds = memory_byte_seconds / u128::from(MIB);
    let billed_gb_seconds = disk_byte_seconds / u128::from(GIB);
    // Growth that does not fit bills nothing: never upward.
    let units = |now: u128, before: u128| u64::try_from(now - before).unwrap_or(0);
    (
        VmSizeMeter {
            start_ticks,
            sampled_at: at.max(prev.sampled_at),
            memory_byte_seconds,
            billed_mb_seconds,
            disk_byte_seconds,
            billed_gb_seconds,
        },
        units(billed_mb_seconds, prev.billed_mb_seconds),
        units(billed_gb_seconds, prev.billed_gb_seconds),
    )
}

/// The configured memory, the real disk and the ordered storage (GB, `-` when not yet read) of a
/// VM, written beside it when it is created. A missing or unreadable file bills neither: the loss
/// is bounded and never billed upward.
fn read_vm_resources(root: &std::path::Path, handle: &str) -> Option<(u64, u64, Option<u64>)> {
    let text = std::fs::read_to_string(cloud_hypervisor::resources_file(root, handle)).ok()?;
    let mut fields = text.split_whitespace();
    let memory_mb: u64 = fields.next()?.parse().ok()?;
    let disk_bytes: u64 = fields.next()?.parse().ok()?;
    let ordered = match fields.next()? {
        "-" => None,
        gb => Some(gb.parse().ok()?),
    };
    Some((memory_mb, disk_bytes, ordered))
}

fn write_vm_resources(
    root: &std::path::Path,
    handle: &str,
    memory_mb: u64,
    disk_bytes: u64,
    ordered_gb: Option<u64>,
) {
    let ordered = ordered_gb.map_or_else(|| "-".to_string(), |gb| gb.to_string());
    let path = cloud_hypervisor::resources_file(root, handle);
    if let Err(error) = std::fs::write(&path, format!("{memory_mb} {disk_bytes} {ordered}\n")) {
        warn!(%handle, %error, "could not record the VM's configured memory and disk; they are not billed");
    }
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// The ordered storage of a lease, in GB, read finalized. `Ok(None)` when the chain has no
/// terms for the lease yet.
#[async_trait]
pub trait OrderedStorage: Send + Sync {
    async fn ordered_storage_gb(&self, lease_id: u64) -> Result<Option<u64>, String>;
}

/// The chain's own record of the ordered limits: the same key and decoder the escrow check uses.
pub struct ChainOrderedStorage(pub Arc<dyn agent_chain::ChainVerifier>);

#[async_trait]
impl OrderedStorage for ChainOrderedStorage {
    async fn ordered_storage_gb(&self, lease_id: u64) -> Result<Option<u64>, String> {
        let key = agent_chain::payout::billing_limits_storage_key(lease_id);
        let raw = self
            .0
            .read_storage_finalized(&key)
            .await
            .map_err(|error| error.to_string())?;
        match raw {
            None => Ok(None),
            Some(bytes) => agent_chain::payout::decode_billing_limits(&bytes)
                .map(|limits| Some(limits.storage_gb))
                .map_err(|error| error.to_string()),
        }
    }
}

/// MU44: an image above a known ordered size is refused. An unknown or zero order never refuses.
pub fn image_exceeds_order(image_bytes: u64, ordered_gb: Option<u64>) -> bool {
    matches!(ordered_gb, Some(gb) if gb > 0 && image_bytes > gb.saturating_mul(GIB))
}

/// The disk a span bills: the real disk, never above the ordered size. An unknown or zero
/// ordered size bills no disk, so a size that is not yet read never bills upward.
pub fn billed_disk_bytes(real_bytes: u64, ordered_gb: Option<u64>) -> u64 {
    match ordered_gb {
        Some(gb) if gb > 0 => real_bytes.min(gb.saturating_mul(GIB)),
        _ => 0,
    }
}

/// Whole seconds since this process first asked, from the monotonic clock.
fn monotonic_seconds() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

/// What a lease pass needs to look at the isolation table again, and how many passes in a row it has
/// been missing or unanswered.
pub struct IsolationWatch {
    runner: Arc<dyn crate::rate_limit::CommandRunner>,
    ids: ids::IdRange,
    subnet: network::VmSubnet,
    missing_passes: std::sync::atomic::AtomicU32,
    unanswered_passes: std::sync::atomic::AtomicU32,
    /// Passes in a row on which one VM's guard could not be loaded again, by workload id.
    guard_passes: std::sync::Mutex<std::collections::HashMap<String, u32>>,
}

/// A table missing on this many passes in a row, with no reload that took, shuts the VMs down.
const MISSING_PASSES_BEFORE_SHUTDOWN: u32 = 2;
/// An nft that gives no answer on this many passes in a row (about a minute) shuts them down too.
const UNANSWERED_PASSES_BEFORE_SHUTDOWN: u32 = 4;

impl VmExecutor {
    /// Looks at the isolation again on a lease pass. The Agent loads its own VM table again, with the
    /// guard tables of each VM, in the same pass; the shared table is the watcher's to load. A VM is
    /// shut down, with its disk kept, only when the isolation stays missing over the passes allowed.
    pub async fn watch_isolation(&self) -> Result<(), ExecutorError> {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(watch) = self.isolation.as_ref() else {
            return Ok(());
        };
        let mut missing: Option<String> = None;
        match firewall::isolation_state(watch.runner.as_ref(), watch.ids) {
            firewall::IsolationState::Loaded => {
                watch.unanswered_passes.store(0, SeqCst);
            }
            firewall::IsolationState::Missing(reason) => {
                watch.unanswered_passes.store(0, SeqCst);
                match self.reload_table(watch) {
                    Ok(()) => match firewall::isolation_state(watch.runner.as_ref(), watch.ids) {
                        firewall::IsolationState::Loaded => {
                            info!("the isolation rules were loaded again");
                        }
                        _ => missing = Some(reason),
                    },
                    Err(error) => missing = Some(format!("{reason}; not loaded again: {error}")),
                }
            }
            firewall::IsolationState::NoAnswer(reason) => {
                let passes = watch.unanswered_passes.fetch_add(1, SeqCst) + 1;
                error!(%reason, passes, "the isolation table cannot be read on a lease pass");
                if passes < UNANSWERED_PASSES_BEFORE_SHUTDOWN {
                    return Ok(());
                }
                return self.shut_down_unconfined(&reason).await;
            }
        }
        // The guards are this Agent's own tables, loaded again on every pass that got an answer, also
        // while the watcher's shared table is missing (the countdown below still applies).
        let mut guard_failed = Vec::new();
        match self.reload_guards(watch).await {
            Ok(failed) => guard_failed = failed,
            Err(error) => {
                missing.get_or_insert(format!("a VM guard is not loaded again: {error}"));
            }
        }
        let table_result = match missing {
            None => {
                watch.missing_passes.store(0, SeqCst);
                Ok(())
            }
            Some(reason) => {
                let passes = watch.missing_passes.fetch_add(1, SeqCst) + 1;
                warn!(%reason, passes, "the isolation is missing on a lease pass");
                if passes < MISSING_PASSES_BEFORE_SHUTDOWN {
                    Ok(())
                } else {
                    self.shut_down_unconfined(&reason).await
                }
            }
        };
        table_result?;
        self.shut_down_unguarded(watch, guard_failed).await
    }

    /// A VM whose guard cannot be loaded again is shut down, with its disk kept, only after that
    /// on two passes in a row. Other VMs go on, and a VM whose guard is back starts counting again.
    async fn shut_down_unguarded(
        &self,
        watch: &IsolationWatch,
        failed: Vec<(String, String)>,
    ) -> Result<(), ExecutorError> {
        let mut to_stop = Vec::new();
        {
            let mut passes = watch.guard_passes.lock().expect("guard passes lock");
            passes.retain(|id, _| failed.iter().any(|(failed_id, _)| failed_id == id));
            for (workload_id, reason) in &failed {
                let count = passes.entry(workload_id.clone()).or_insert(0);
                *count += 1;
                warn!(%reason, %workload_id, passes = *count, "a VM's guard is not loaded again on a lease pass");
                if *count >= MISSING_PASSES_BEFORE_SHUTDOWN {
                    to_stop.push(workload_id.clone());
                }
            }
            for workload_id in &to_stop {
                passes.remove(workload_id);
            }
        }
        for workload_id in &to_stop {
            if let Err(error) = self.stop_keeping_volumes(workload_id).await {
                error!(%error, %workload_id, "a VM without its guard could not be shut down; it is tried again on the next pass");
            }
        }
        Ok(())
    }

    /// Loads this Agent's VM table again: the rule for its own range, in one nft run. The table
    /// is this Agent's alone, so the container watcher never removes it.
    fn reload_table(&self, watch: &IsolationWatch) -> Result<(), String> {
        firewall::load_vm_table(
            watch.runner.as_ref(),
            &self.settings.vm_sockets_dir,
            watch.ids,
        )
        .map_err(|error| error.to_string())
    }

    /// Loads again the guard tables of each VM that holds one and has lost it. Every VM is tried:
    /// the ones that fail are returned with their reason, and the others are not held up by them.
    async fn reload_guards(&self, watch: &IsolationWatch) -> Result<Vec<(String, String)>, String> {
        let root = self.settings.vm_sockets_dir.as_path();
        let held = vms_holding_capacity(&self.state, root).map_err(|error| error.to_string())?;
        let mut failed = Vec::new();
        for workload_id in held {
            // The guard is looked at without the lock, so a VM's long operation (an image download)
            // does not hold up the watch. Only a missing guard is loaded, under the lock, with
            // the record read again there.
            match self.reload_guard_of(watch, root, &workload_id, false) {
                Ok(false) => {}
                Ok(true) => {
                    let _guard = self.operation_lock.lock().await;
                    if let Err(reason) = self.reload_guard_of(watch, root, &workload_id, true) {
                        failed.push((workload_id, reason));
                    }
                }
                Err(reason) => failed.push((workload_id, reason)),
            }
        }
        Ok(failed)
    }

    /// The guard of one VM: its tap is its key, and its guest address comes from its slot. Without
    /// `load`, only tells whether the guard is missing (true); with `load`, loads it and returns true.
    fn reload_guard_of(
        &self,
        watch: &IsolationWatch,
        root: &std::path::Path,
        workload_id: &str,
        load: bool,
    ) -> Result<bool, String> {
        {
            let record = match self.state.workload(workload_id) {
                Ok(record) => record,
                // Stopped or given up since the list was read: there is no guard to put back.
                Err(LocalStateError::WorkloadNotFound(_)) => return Ok(false),
                Err(error) => return Err(error.to_string()),
            };
            let Some(key) = record.vm_handle.clone() else {
                return Ok(false);
            };
            let text = std::fs::read_to_string(network::slot_file(root, &key))
                .map_err(|error| format!("the slot record of {key} cannot be read: {error}"))?;
            let slot = text
                .trim()
                .parse::<u32>()
                .map_err(|error| format!("the slot record of {key} is not a slot: {error}"))?;
            let (table, _) = firewall::guard_tables(slot);
            let listed = watch
                .runner
                .run(
                    "nft",
                    &[
                        "list".to_string(),
                        "table".to_string(),
                        "inet".to_string(),
                        table,
                    ],
                )
                .map_err(|error| error.to_string())?;
            if listed.status.success() {
                return Ok(false);
            }
            if !load {
                return Ok(true);
            }
            let addresses = watch
                .subnet
                .addresses_for(slot)
                .map_err(|error| error.to_string())?;
            let script = firewall::guard_script(slot, &key, addresses.guest);
            firewall::load_guard(
                watch.runner.as_ref(),
                &root.join(format!("{key}.guard-reload.nft")),
                &script,
            )
            .map_err(|error| error.to_string())?;
            Ok(true)
        }
    }

    /// Shuts down every VM that holds capacity, with its disk kept, until its lease ends.
    async fn shut_down_unconfined(&self, reason: &str) -> Result<(), ExecutorError> {
        let held = vms_holding_capacity(&self.state, &self.settings.vm_sockets_dir)?;
        if held.is_empty() {
            return Ok(());
        }
        warn!(%reason, ?held, "VMs are left without isolation: they are shut down, their disks kept; run network-policy apply to restore the table");
        for workload_id in &held {
            if let Err(error) = self.stop_keeping_volumes(workload_id).await {
                error!(%error, %workload_id, "a VM without isolation could not be shut down; it is tried again on the next pass");
            }
        }
        Ok(())
    }
}

impl VmExecutor {
    /// with the VM option off but VMs left, the executor only stops them and ends their
    /// leases; it refuses any new VM.
    pub async fn connect_stop_only(
        state: Arc<LocalState>,
        settings: ExecutorSettings,
    ) -> Result<Self, ExecutorError> {
        let mut executor = Self::connect_with(state, settings, true).await?;
        executor.accepts_new = false;
        Ok(executor)
    }

    /// `chain` is the Agent's chain reader, or None when this Agent has none. It is required, so a
    /// start path cannot leave the ordered storage unset by accident (ADR-078 Amendment 3).
    pub async fn connect(
        state: Arc<LocalState>,
        settings: ExecutorSettings,
        chain: Option<Arc<dyn agent_chain::ChainVerifier>>,
    ) -> Result<Self, ExecutorError> {
        let mut executor = Self::connect_with(state, settings, false).await?;
        executor.ordered =
            chain.map(|chain| Arc::new(ChainOrderedStorage(chain)) as Arc<dyn OrderedStorage>);
        Ok(executor)
    }

    /// The ordered storage of a lease, when this Agent can read it now. None is "not known".
    async fn read_ordered_gb(&self, lease_id: &str) -> Option<u64> {
        let source = self.ordered.as_ref()?;
        match source.ordered_storage_gb(lease_id.parse().ok()?).await {
            Ok(ordered) => ordered,
            Err(error) => {
                warn!(lease_id, %error, "the ordered storage of a VM's lease was not read; its disk is not billed until it is");
                None
            }
        }
    }

    /// The memory and disk bytes a span of this VM bills, from the record written at its deploy.
    /// An order that was not known then is read again, and kept. No record, nothing billed.
    async fn billed_sizes(&self, handle: &str, lease_id: &str) -> (u64, u64) {
        let root = &self.settings.vm_sockets_dir;
        let Some((memory_mb, real_disk, mut ordered)) = read_vm_resources(root, handle) else {
            return (0, 0);
        };
        if ordered.is_none() {
            ordered = self.read_ordered_gb(lease_id).await;
            if ordered.is_some() {
                write_vm_resources(root, handle, memory_mb, real_disk, ordered);
            }
        }
        (
            memory_mb.saturating_mul(MIB),
            billed_disk_bytes(real_disk, ordered),
        )
    }

    /// Whether the VM itself runs, not only its VMM, which stays after its VM was shut down.
    async fn vm_runs(&self, workload_id: &str, handle: &str) -> bool {
        // Unlike `handle_is_ours`, a key that holds no name is not enough here.
        let named = matches!(self.name_held_by(handle), Ok(Some(name)) if name == format!("openinfra-{workload_id}"));
        named && matches!(self.engine.inspect(handle).await, Ok(observation) if observation.running)
    }

    async fn connect_with(
        state: Arc<LocalState>,
        settings: ExecutorSettings,
        stop_only: bool,
    ) -> Result<Self, ExecutorError> {
        // hands each VM's files to the VMM account, which only root can do.
        check_agent_privilege(unsafe_effective_uid())?;
        // the settings the VMs run under must not change while one of them is not stopped.
        let settings = effective_vm_settings(&state, &settings)?;
        // ADR-079 amendment 1: the VMs' addresses come from an operator subnet, and their
        // traffic is confined by the shared isolation table, which must be loaded.
        let vm_subnet = settings.vm_subnet.as_deref().ok_or_else(|| {
            ExecutorError::InvalidRequest(
                "the VM backend is refused: OPENINFRA_AGENT_VM_SUBNET is not set".to_string(),
            )
        })?;
        // the VMM's folders must lie outside the Agent's state directory, which only root reads.
        if settings
            .vm_sockets_dir
            .components()
            .any(|part| part.as_os_str() == ".openinfra-state")
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "the VM backend is refused: OPENINFRA_AGENT_VM_SOCKETS_DIR {} is inside the Agent's state directory; use a folder of its own, such as /var/lib/openinfra-vm",
                settings.vm_sockets_dir.display()
            )));
        }
        // VH86: a VM folder that already exists must be root's, closed to others, and not a link.
        // A VM being stopped is not refused by it either: it is named, as the overlap is.
        if let Err(error) = check_vm_folder(&settings.vm_sockets_dir) {
            if !stop_only {
                return Err(error);
            }
            warn!(%error, "the VM folder is not safe; the VMs left are stopped all the same");
        }
        let subnet = network::VmSubnet::parse(vm_subnet, settings.max_vm_workloads)?;
        // A VM being stopped is not refused by an overlap or a uid clash; it is named.
        let overlap = network::host_ipv4_networks_outside_own_taps(&subnet)
            .and_then(|networks| subnet.check_no_overlap(&networks));
        if let Err(error) = overlap {
            if !stop_only {
                return Err(error);
            }
            warn!(%error, "the VM subnet overlaps a host network; the VMs left are stopped all the same");
        }
        // ADR-079 amendment 1: each slot's VM runs as its own uid and gid, from a range the
        // operator reserved. The range must hold every slot and clash with no account on the host.
        let id_text = settings.vm_id_range.as_deref().ok_or_else(|| {
            ExecutorError::InvalidRequest(
                "the VM backend is refused: OPENINFRA_AGENT_VM_ID_RANGE is not set".to_string(),
            )
        })?;
        let ids = ids::IdRange::parse(id_text)?;
        // In stop-only mode these are warnings, so a VM left can still be stopped.
        let uids = ids
            .check_holds(subnet.slot_capacity())
            .and_then(|()| ids::check_free_on_host(&ids));
        if let Err(error) = uids {
            if !stop_only {
                return Err(error);
            }
            warn!(%error, "the VM uid range is not clean on this host; the VMs left are stopped all the same");
        }
        // The firmware every VM boots: required, and it must be a file.
        // A VM being stopped needs none of the start checks: firmware, forwarding, the isolation
        // table, landlock and the VMM version. Those are asked only when a VM may be started.
        let firmware = match settings.vm_firmware.clone() {
            Some(path) => path,
            None if stop_only => PathBuf::new(),
            None => {
                return Err(ExecutorError::InvalidRequest(
                    "the VM backend is refused: OPENINFRA_AGENT_VM_FIRMWARE is not set".to_string(),
                ))
            }
        };
        if !stop_only && !firmware.is_file() {
            return Err(ExecutorError::InvalidRequest(format!(
                "the VM backend is refused: the firmware {} is not a file",
                firmware.display()
            )));
        }
        let forwarding =
            std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
        if !stop_only && !firewall::ip_forwarding_enabled(&forwarding) {
            return Err(ExecutorError::Engine(
                "the VM backend is refused: IPv4 forwarding is off (net.ipv4.ip_forward must be 1)"
                    .to_string(),
            ));
        }
        let runner: Arc<dyn crate::rate_limit::CommandRunner> =
            Arc::new(crate::rate_limit::SystemCommandRunner);
        if !stop_only {
            // This Agent's VM table is loaded before the check that reads it (a fresh host has none).
            firewall::prepare_start(runner.as_ref(), &settings.vm_sockets_dir, ids)?;
            cloud_hypervisor::check_landlock_support(&settings.cloud_hypervisor_binary).await?;
        }
        let watch_runner = Arc::clone(&runner);
        let engine = Arc::new(
            cloud_hypervisor::CloudHypervisorEngine::connect(
                settings.cloud_hypervisor_binary.clone(),
                settings.vm_sockets_dir.clone(),
                firmware.clone(),
                cloud_hypervisor::VmmSecurityPolicy {
                    setpriv_binary: settings.setpriv_binary.clone(),
                    kvm_group: settings.vmm_kvm_group.clone(),
                    seccomp: true,
                    firmware: firmware.clone(),
                },
                Some(cloud_hypervisor::VmNetwork {
                    subnet,
                    runner,
                    ids,
                }),
            )?
            .with_serial_log(settings.vm_serial_log),
        );
        if settings.vm_disk_limit_bytes == 0
            || settings.vm_disk_limit_bytes > disk::MAX_VM_DISK_BYTES
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "VM disk limit {} bytes is outside 1..={} bytes",
                settings.vm_disk_limit_bytes,
                disk::MAX_VM_DISK_BYTES
            )));
        }
        if !stop_only {
            cloud_hypervisor::check_cloud_hypervisor_version(&settings.cloud_hypervisor_binary)
                .await?;
        }
        let image_fetcher =
            image::HttpsImageFetcher::with_trust_root(settings.vm_image_trust_root.as_deref())?;
        let mut executor = Self::with_parts(engine, state, settings, Arc::new(image_fetcher))?;
        executor.isolation = Some(IsolationWatch {
            runner: watch_runner,
            ids,
            subnet,
            missing_passes: std::sync::atomic::AtomicU32::new(0),
            unanswered_passes: std::sync::atomic::AtomicU32::new(0),
            guard_passes: std::sync::Mutex::new(std::collections::HashMap::new()),
        });
        // This Agent's VM table is loaded before any VM is recovered or started.
        if let Some(watch) = executor.isolation.as_ref() {
            executor.reload_table(watch).map_err(|error| {
                ExecutorError::Engine(format!("the VM table cannot be loaded: {error}"))
            })?;
        }
        executor.recover().await?;
        // The isolation is looked at again on each lease pass, which loads this Agent's VM table again
        // before any VM is shut down (a start is not a reason to shut down).
        Ok(executor)
    }

    fn with_parts(
        engine: Arc<dyn VmEngine>,
        state: Arc<LocalState>,
        settings: ExecutorSettings,
        image_fetcher: Arc<dyn ImageFetcher>,
    ) -> Result<Self, ExecutorError> {
        let operation_lock = lock_for_state(&state);
        Ok(Self {
            engine,
            state,
            settings,
            image_fetcher,
            operation_lock,
            promised_bytes: Arc::new(std::sync::Mutex::new(0)),
            #[cfg(test)]
            test_reservation: None,
            accepts_new: true,
            isolation: None,
            usage_meters: Default::default(),
            network_meters: Default::default(),
            vmm_starts: Default::default(),
            vm_sizes: Default::default(),
            usage_clock: Arc::new(|_| monotonic_seconds()),
            ordered: None,
            sampling: Default::default(),
        })
    }

    #[cfg(test)]
    fn with_engine(
        engine: Arc<dyn VmEngine>,
        state: Arc<LocalState>,
        settings: ExecutorSettings,
        image_fetcher: Arc<dyn ImageFetcher>,
    ) -> Result<Self, ExecutorError> {
        Self::with_parts(engine, state, settings, image_fetcher)
    }

    /// Validates `request` against policy and produces the `WorkloadRecord`
    /// to reserve -- the VM analog of `DockerExecutor::deployment`. Does
    /// **not** touch the image cache or the engine; those are `deploy`'s
    /// own async steps, kept out of this synchronous validation function
    /// the same way Docker's `deployment()` builds a `ContainerSpec`
    /// without itself pulling the image.
    fn validate(&self, request: &VmDeployRequest) -> Result<WorkloadRecord, ExecutorError> {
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
        if request.vcpus == 0 || request.vcpus > self.settings.max_vm_vcpus {
            return Err(ExecutorError::InvalidRequest(
                "vcpus must be positive and within policy".to_string(),
            ));
        }
        if request.memory_mb <= 0 || request.memory_mb > self.settings.max_vm_memory_mb {
            return Err(ExecutorError::InvalidRequest(
                "memory_mb must be positive and within policy".to_string(),
            ));
        }
        image::validate_sha256_hex(&request.vm_image_sha256)?;
        if !request.vm_image_url.starts_with("https://") {
            return Err(ExecutorError::InvalidRequest(
                "vm_image_url must use https://".to_string(),
            ));
        }
        if request.lease_end <= 0 {
            return Err(ExecutorError::InvalidRequest(
                "lease_end must be a positive timestamp".to_string(),
            ));
        }
        // ADR-025 §3 / ADR-033 §5: 0 is the valid, common "no bandwidth
        // requirement declared" case, mirroring `deployment()`'s
        // identical check for the Docker path -- only negative or
        // above-policy is rejected.
        if request.egress_mbps < 0 || request.egress_mbps > self.settings.max_egress_mbps {
            return Err(ExecutorError::InvalidRequest(
                "egress_mbps must not be negative and must be within policy".to_string(),
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update(request.lease_id.as_bytes());
        hasher.update([0]);
        hasher.update(request.vm_image_url.as_bytes());
        hasher.update([0]);
        hasher.update(request.vm_image_sha256.as_bytes());
        hasher.update(request.vcpus.to_be_bytes());
        hasher.update(request.memory_mb.to_be_bytes());
        let spec_hash: [u8; 32] = hasher.finalize().into();
        Ok(WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: request.workload_id.clone(),
            lease_id: request.lease_id.clone(),
            image: request.vm_image_url.clone(),
            spec_hash,
            container_id: None,
            vm_handle: None,
            runtime: WorkloadRuntime::Vm,
            phase: WorkloadPhase::Provisioning,
            // A VM that declares no outgoing limit gets the provider's default, as a container does.
            egress_mbps: self.settings.egress_limit(request.egress_mbps),
            rate_limited: false,
            lease_end: Some(request.lease_end),
            first_lease_end: None,
            // ADR-034 §5: Cinder volumes and VM boot disks are
            // deliberately separate mechanisms -- attaching a Cinder
            // volume to a VM workload is out of scope (ADR-034 §8), and
            // a VM request with `DeployRequest.volumes` is refused before
            // it reaches this path.
            volume_mounts: Vec::new(),
            // ADR-035 §5: this ADR says nothing about VM-workload
            // security groups (out of scope); a VM record never carries
            // one, matching `volume_mounts`' own "ignored on this path"
            // precedent immediately above.
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        })
    }

    /// Applies `record.egress_mbps`'s `tc` ceiling to the VM identified by
    /// `handle` if a bandwidth reservation was declared (`egress_mbps >
    /// 0`) and hasn't already been successfully applied
    /// (`!record.rate_limited`) -- the VM analog of
    /// `DockerExecutor::apply_rate_limit_if_needed`, reusing that method's
    /// exact reasoning verbatim: idempotent both ways (a no-op if there's
    /// nothing to do, safe to call again after a prior failure), and a
    /// `rate_limit()` failure is deliberately never propagated as an
    /// error and never changes `record.phase` -- by the time every caller
    /// reaches this, the VM is already confirmed running via Cloud
    /// Hypervisor's own `vm.info`, so it is genuinely consuming real
    /// CPU/memory/network resources regardless of whether its egress
    /// ceiling could be applied. `record.rate_limited` stays `false`,
    /// which is exactly the signal this method itself checks on its next
    /// call -- from a retried `deploy()` or from `recover()` after an
    /// Agent restart. Errors are logged, not swallowed silently.
    async fn apply_rate_limit_if_needed(&self, record: &mut WorkloadRecord, handle: &str) {
        if record.egress_mbps <= 0 || record.rate_limited {
            return;
        }
        match self.engine.rate_limit(handle, record.egress_mbps).await {
            Ok(()) => record.rate_limited = true,
            Err(error) => {
                warn!(
                    workload_id = %record.workload_id,
                    %handle,
                    egress_mbps = record.egress_mbps,
                    %error,
                    "rate limit not applied for a running VM; will retry on the next deploy/recover call"
                );
            }
        }
    }

    /// ADR-033 §6/§7: the fail-closed quota gate. `max_vm_workloads == 0`
    /// (the default) rejects **every** deploy attempt explicitly, before
    /// any validation, image fetch, or capacity reservation runs -- never
    /// a silent no-op, and never something a malformed request could
    /// short-circuit past.
    /// refuses a fresh VM when the disks already reserved for the Agent's VMs, each
    /// at the operator's limit, do not fit the free space. The reservation counts every VM
    /// that holds capacity, including the one being deployed (it is already recorded as
    /// starting), so several VMs cannot together fill the disk.
    /// The disk a download under way is promised: the larger of the VM disk limit and the image
    /// maximum, since a download may hold the latter whatever the limit is.
    fn download_reservation(&self) -> u64 {
        #[cfg(test)]
        if let Some(bytes) = self.test_reservation {
            return bytes;
        }
        self.settings
            .vm_disk_limit_bytes
            .max(image::MAX_IMAGE_BYTES)
    }

    /// Counts `bytes` as promised to a download until the guard is dropped.
    fn promise_download(&self, bytes: u64) -> DownloadPromise {
        *self.promised_bytes.lock().expect("promised bytes") += bytes;
        DownloadPromise {
            promised: Arc::clone(&self.promised_bytes),
            bytes,
        }
    }

    fn check_disk_reservation(&self) -> Result<(), ExecutorError> {
        let dir = self.settings.vm_sockets_dir.as_path();
        make_vm_folder(dir)
            .map_err(|error| ExecutorError::Engine(format!("creating VM sockets dir: {error}")))?;
        // The same count as the room (see vms_holding_capacity).
        let active = vms_holding_capacity(&self.state, dir)?.len() as u64;
        let limit = self.settings.vm_disk_limit_bytes;
        // The downloads under way are promised their disk too.
        let promised = *self.promised_bytes.lock().expect("promised bytes");
        let needed = active.saturating_mul(limit).saturating_add(promised);
        let free = image::free_bytes(dir)
            .map_err(|error| ExecutorError::Engine(format!("checking free disk: {error}")))?;
        if free < needed {
            return Err(ExecutorError::Engine(format!(
                "VM disk reservation refused: {active} VM(s) at {limit} bytes each need {needed} bytes, \
                 {free} bytes free in {}",
                dir.display()
            )));
        }
        Ok(())
    }

    fn check_vm_workloads_enabled(&self) -> Result<(), ExecutorError> {
        if self.settings.max_vm_workloads == 0 {
            return Err(ExecutorError::VmDisabled);
        }
        Ok(())
    }

    pub async fn deploy(&self, request: VmDeployRequest) -> Result<String, ExecutorError> {
        self.check_vm_workloads_enabled()?;
        if !self.accepts_new {
            return Err(ExecutorError::VmDisabled);
        }
        let guard = self.operation_lock.lock().await;
        let candidate = self.validate(&request)?;
        let reservation = self
            .state
            .reserve_workload(&candidate, self.settings.max_vm_workloads)?;
        let mut record = self.state.workload(&candidate.workload_id)?;
        if record.runtime != WorkloadRuntime::Vm {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} is not a VM workload",
                record.workload_id
            )));
        }

        // a repeated deploy never acts on a handle another workload's name holds.
        if reservation == Reservation::Existing {
            self.disown_stale_handle(&mut record)?;
        }

        // a repeated deploy does not cancel a stop in progress, as the container path refuses.
        if record.phase == WorkloadPhase::Stopping {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} is being stopped",
                record.workload_id
            )));
        }

        if reservation == Reservation::Existing
            && record.phase == WorkloadPhase::Stopped
            && record.vm_handle.is_none()
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} was already stopped",
                record.workload_id
            )));
        }

        if reservation == Reservation::Existing {
            if let Some(handle) = record.vm_handle.clone() {
                let observation = self.engine.inspect(&handle).await?;
                if observation.running {
                    // Retried deploy() for an already-running VM -- a
                    // prior attempt may have gotten this far and then
                    // failed to apply the tc rule (see
                    // apply_rate_limit_if_needed's doc comment). Mirrors
                    // DockerExecutor::deploy's identical reconciliation
                    // on its own idempotent-retry path.
                    self.apply_rate_limit_if_needed(&mut record, &handle).await;
                    record.phase = WorkloadPhase::Running;
                    self.state.store_workload(&record)?;
                    return Ok(handle);
                }
                if record.phase == WorkloadPhase::Stopped {
                    return Err(ExecutorError::StateConfirmation(handle));
                }
            }
        }

        // The download's own disk is promised before the space is checked, so the check counts it.
        let promise = self.promise_download(self.download_reservation());
        // the disk every VM may grow to is reserved against the free
        // space before any image is downloaded. Checked for a fresh VM only.
        if record.vm_handle.is_none() {
            if let Err(error) = self.check_disk_reservation() {
                record.phase = WorkloadPhase::Failed;
                self.state.store_workload(&record)?;
                return Err(error);
            }
        }

        // ADR-033 §4: fetched and digest-verified before any engine call
        // -- never after, mirroring the Docker-side image-pull-before-
        // create ordering, but here the verification is the boot-safety
        // gate itself (Docker's own registry already enforces content
        // addressing by digest; a qcow2 blob over plain HTTPS has no
        // such built-in guarantee).
        // The download (up to its timeout, and the URL is the customer's) runs without the
        // operation lock, so the other VMs' stops and guard checks do not wait for it.
        drop(guard);
        let fetched = image::fetch_and_verify_image(
            self.image_fetcher.as_ref(),
            &self.settings.vm_image_cache_dir,
            &request.vm_image_url,
            &request.vm_image_sha256,
        )
        .await;
        drop(promise);
        let _guard = self.operation_lock.lock().await;
        // A stop, or a change of the record, that came meanwhile is not written over: the download is
        // then refused (its image stays in the cache).
        let current = self.state.workload(&record.workload_id)?;
        if current.phase != record.phase || current.vm_handle != record.vm_handle {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} changed while its image was fetched",
                record.workload_id
            )));
        }
        // A workload stopped for good meanwhile (given up or retired) is not started.
        if self.state.is_given_up(&record.workload_id)?
            || self.state.is_retired(&record.workload_id)?
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} was stopped for good while its image was fetched",
                record.workload_id
            )));
        }
        let image_path = match fetched {
            Ok(image_path) => image_path,
            Err(error) => {
                if record.vm_handle.is_none() {
                    record.phase = WorkloadPhase::Failed;
                    self.state.store_workload(&record)?;
                }
                return Err(error);
            }
        };

        // the image's declared virtual size must fit the operator's limit, and
        // that limit is what was reserved above.
        // The real disk is the image's virtual size: the disk the VM has today.
        let mut real_disk = 0;
        let mut ordered_gb = None;
        if record.vm_handle.is_none() {
            let limit = self.settings.vm_disk_limit_bytes;
            let refusal = match disk::qcow2_virtual_size(&image_path) {
                Ok(size) if size > limit => Some(format!(
                    "VM image virtual size is {size} bytes, above the disk limit of {limit} bytes"
                )),
                Ok(size) => {
                    real_disk = size;
                    ordered_gb = self.read_ordered_gb(&request.lease_id).await;
                    // ADR-078 Amendment 3 (MU44): refused only when the ordered size is known.
                    image_exceeds_order(size, ordered_gb).then(|| {
                        format!(
                            "VM image virtual size is {size} bytes, above the ordered storage of {} GB",
                            ordered_gb.unwrap_or(0)
                        )
                    })
                }
                Err(error) => Some(error.to_string()),
            };
            if let Some(message) = refusal {
                record.phase = WorkloadPhase::Failed;
                self.state.store_workload(&record)?;
                return Err(ExecutorError::InvalidRequest(message));
            }
        }

        // A VM that was there before this deploy may have run: its disk holds the customer's data.
        let was_there = record.vm_handle.is_some();
        let handle = match record.vm_handle.clone() {
            Some(handle) => {
                self.confined_again(&record.workload_id)?;
                handle
            }
            None => {
                let spec = VmSpec {
                    name: format!("openinfra-{}", request.workload_id),
                    vcpus: request.vcpus,
                    memory_mb: request.memory_mb,
                    image_path,
                    firmware_path: PathBuf::new(),
                };
                let handle = match self.engine.create(&spec).await {
                    Ok(handle) => handle,
                    Err(error) => {
                        record.phase = WorkloadPhase::Failed;
                        self.state.store_workload(&record)?;
                        return Err(error);
                    }
                };
                record.vm_handle = Some(handle.clone());
                write_vm_resources(
                    &self.settings.vm_sockets_dir,
                    &handle,
                    u64::try_from(request.memory_mb).unwrap_or(0),
                    real_disk,
                    ordered_gb,
                );
                // a new VM has no limit yet, whatever the dropped one had.
                record.rate_limited = false;
                record.phase = WorkloadPhase::Starting;
                if let Err(error) = self.state.store_workload(&record) {
                    if let Err(cleanup_error) =
                        self.remove_recorded(&record.workload_id, &handle).await
                    {
                        tracing::error!(%handle, %cleanup_error, "failed to remove VM after persistence failure");
                    }
                    return Err(error.into());
                }
                handle
            }
        };

        // As in DockerExecutor::deploy: a retried record takes its slot
        // before the VM boots.
        if record.phase != WorkloadPhase::Starting {
            record.phase = WorkloadPhase::Starting;
            self.state.store_workload(&record)?;
        }
        if let Err(error) = self.engine.start(&handle).await {
            if was_there {
                record.phase = self.down_after_failed_start(&handle).await;
                self.state.store_workload(&record)?;
                return Err(error);
            }
            // with cloud-hypervisor the VM boots as its VMM starts, so a start that failed to
            // answer may still have a running VM. Remove it now if we can; the handle stays on the
            // record, so a later stop or retire removes it if we cannot.
            match self.remove_recorded(&record.workload_id, &handle).await {
                // a removed VM leaves no handle, so a retried deploy creates a new one.
                Ok(()) | Err(ExecutorError::NotFound(_)) => {
                    record.vm_handle = None;
                    // with no handle there is no limit on a VM; the next one is set again.
                    record.rate_limited = false;
                }
                Err(cleanup) => {
                    warn!(%handle, %cleanup, "could not remove a VM whose start failed; the record keeps its handle");
                }
            }
            record.phase = WorkloadPhase::Failed;
            self.state.store_workload(&record)?;
            return Err(error);
        }
        let observation = self.engine.inspect(&handle).await?;
        if !observation.running {
            record.phase = WorkloadPhase::Failed;
            self.state.store_workload(&record)?;
            return Err(ExecutorError::StateConfirmation(handle));
        }
        // ADR-033 §5: the fourth quota, applied only now that the VM's
        // tap device is actually attached and Cloud Hypervisor has
        // confirmed it running -- same ordering ADR-025 §3 requires for
        // the Docker path. See apply_rate_limit_if_needed's doc comment
        // for why a failure here does not fail deploy() or mark the
        // workload Failed.
        self.apply_rate_limit_if_needed(&mut record, &handle).await;
        record.phase = WorkloadPhase::Running;
        self.state.store_workload(&record)?;
        info!(workload_id = %record.workload_id, %handle, "Cloud Hypervisor confirmed VM running");
        Ok(handle)
    }

    /// A VM shut down because its isolation was missing is started again only once the rules are
    /// back. Nothing is changed or removed when they are not: the deploy is refused.
    fn confined_again(&self, workload_id: &str) -> Result<(), ExecutorError> {
        let Some(watch) = self.isolation.as_ref() else {
            return Ok(());
        };
        if let firewall::IsolationState::Missing(reason)
        | firewall::IsolationState::NoAnswer(reason) =
            firewall::isolation_state(watch.runner.as_ref(), watch.ids)
        {
            return Err(ExecutorError::Engine(format!(
                "the VM is not started again without its isolation: {reason}"
            )));
        }
        self.reload_guard_of(watch, &self.settings.vm_sockets_dir, workload_id, true)
            .map(|_| ())
            .map_err(|reason| {
                ExecutorError::Engine(format!(
                    "the VM is not started again without its guard: {reason}"
                ))
            })
    }

    /// The phase of a VM that was there before, after a start that failed: its disk stays until the
    /// lease ends. It is Failed once it is seen or put down, and Lost while it may still run.
    async fn down_after_failed_start(&self, handle: &str) -> WorkloadPhase {
        if matches!(self.engine.inspect(handle).await, Ok(seen) if !seen.running) {
            return WorkloadPhase::Failed;
        }
        let Err(error) = self.shut_down(handle).await else {
            return WorkloadPhase::Failed;
        };
        warn!(%handle, %error, "a VM whose start failed did not shut down; its VMM is killed and its disk kept");
        match self.engine.kill(handle).await {
            Ok(()) => WorkloadPhase::Failed,
            Err(error) => {
                warn!(%handle, %error, "the VMM could not be killed; the VM may still run");
                WorkloadPhase::Lost
            }
        }
    }

    pub async fn stop(&self, workload_id: &str) -> Result<(), ExecutorError> {
        self.stop_vm(workload_id, false).await
    }

    /// `stop` for a lease whose term is over: a VM that runs is marked first
    /// (ADR-039 Amendment 7).
    pub async fn stop_at_term(&self, workload_id: &str) -> Result<(), ExecutorError> {
        self.stop_vm(workload_id, true).await
    }

    async fn stop_vm(&self, workload_id: &str, at_term: bool) -> Result<(), ExecutorError> {
        let _guard = self.operation_lock.lock().await;
        let mut record = match self.state.workload(workload_id) {
            Ok(record) => record,
            Err(LocalStateError::WorkloadNotFound(_)) => {
                return self.stop_unrecorded(workload_id).await
            }
            Err(error) => return Err(error.into()),
        };
        if record.runtime != WorkloadRuntime::Vm {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {workload_id} is not a VM workload"
            )));
        }
        if record.phase == WorkloadPhase::Stopped {
            return Ok(());
        }
        self.disown_stale_handle(&mut record)?;
        // a VM record without a handle may still have a VMM (an Agent killed between spawn and
        // record), so the VM is removed by its key, which the workload id gives without the record.
        let Some(handle) = record.vm_handle.clone() else {
            // without a recorded handle, only a VM whose key names this workload is removed.
            self.remove_unrecorded(workload_id).await?;
            record.phase = WorkloadPhase::Stopped;
            self.state.store_workload(&record)?;
            return Ok(());
        };
        // Only a VM seen running now stopped because the term ended.
        if at_term
            && record.phase == WorkloadPhase::Running
            && matches!(self.engine.inspect(&handle).await, Ok(seen) if seen.running)
        {
            if let Err(error) = self.state.mark_term_end(&record) {
                warn!(%workload_id, %error, "the end of the term is not marked: this stop gets no signed entry");
            }
        }
        // A failed VM too: its disk goes with the stop.
        record.phase = WorkloadPhase::Stopping;
        self.state.store_workload(&record)?;
        // a VMM that refuses or does not answer the shutdown is removed all the same. The
        // remove kills it; a stop that stops here would hold the lease for ever.
        if let Err(error) = self.shut_down(&handle).await {
            warn!(%workload_id, %handle, %error, "shutdown failed; the VM is removed instead");
        }
        match self.remove_recorded(workload_id, &handle).await {
            Ok(()) | Err(ExecutorError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        record.phase = WorkloadPhase::Stopped;
        self.state.store_workload(&record)?;
        info!(%workload_id, %handle, "Cloud Hypervisor confirmed VM stopped");
        Ok(())
    }

    /// removes a VM of a workload whose record has no handle, but only when the name recorded for
    /// its key is this workload's own name. Another name, or none, means nothing here is this
    /// workload's, and nothing is removed. Called under the operation lock.
    async fn remove_unrecorded(&self, workload_id: &str) -> Result<(), ExecutorError> {
        let key = handle_for_workload(workload_id);
        if self.name_held_by(&key)?.as_deref() != Some(format!("openinfra-{workload_id}").as_str())
        {
            return Ok(());
        }
        match self.engine.remove(&key).await {
            Ok(()) | Err(ExecutorError::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// the name the key's name file holds, if any. A file that cannot be read is an error,
    /// not "nothing here": a VMM may still run under that key.
    fn name_held_by(&self, key: &str) -> Result<Option<String>, ExecutorError> {
        // A recorded handle is always a VM key, since the engine makes only keys. Anything else is a
        // damaged record: it is an error, so no path goes on past it as if its VM were not there.
        if !cloud_hypervisor::is_vm_key(key) {
            return Err(ExecutorError::Engine(format!(
                "the recorded VM handle {key} is not a VM key"
            )));
        }
        match std::fs::read_to_string(cloud_hypervisor::name_file(
            &self.settings.vm_sockets_dir,
            key,
        )) {
            Ok(held) => Ok(Some(held)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(ExecutorError::Engine(format!(
                "cannot read the name of VM {key}: {error}"
            ))),
        }
    }

    /// a recorded handle is this workload's only while the name its key holds is this
    /// workload's, or none is held. Another name means the key is another VM's now, so the record
    /// drops the handle and stores that, and the path goes on as for a record without one. This runs
    /// before any shutdown, so no other workload's VM is shut down through a stale handle.
    fn disown_stale_handle(&self, record: &mut WorkloadRecord) -> Result<(), ExecutorError> {
        let Some(handle) = record.vm_handle.clone() else {
            return Ok(());
        };
        if !self.handle_is_ours(&record.workload_id, &handle)? {
            warn!(workload_id = %record.workload_id, %handle, "the recorded VM key holds another workload's name; the handle is dropped");
            record.vm_handle = None;
            // the limit went with the dropped handle, so the next VM's is set again.
            record.rate_limited = false;
            self.state.store_workload(&*record)?;
        }
        Ok(())
    }

    /// whether a recorded handle is this workload's, read without writing anything: the name
    /// its key holds is this workload's, or none is held. Shared by every path that reads a handle.
    fn handle_is_ours(&self, workload_id: &str, handle: &str) -> Result<bool, ExecutorError> {
        Ok(self
            .name_held_by(handle)?
            .is_none_or(|held| held == format!("openinfra-{workload_id}")))
    }

    /// the one check before a recorded handle is removed, for every path that removes one. A
    /// name file that holds another workload's name means the key is another VM's, so nothing is
    /// removed here.
    async fn remove_recorded(&self, workload_id: &str, handle: &str) -> Result<(), ExecutorError> {
        if let Some(held) = self.name_held_by(handle)? {
            if held != format!("openinfra-{workload_id}") {
                return Ok(());
            }
        }
        self.engine.remove(handle).await
    }

    /// The VM form of `Executor::retire`.
    pub async fn retire(&self, workload_id: &str) -> Result<bool, ExecutorError> {
        let _guard = self.operation_lock.lock().await;
        let mut record = match self.state.workload(workload_id) {
            Ok(record) => record,
            Err(LocalStateError::WorkloadNotFound(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        self.disown_stale_handle(&mut record)?;
        match record.phase {
            WorkloadPhase::Stopped => {
                self.state.retire_workload(workload_id)?;
                return Ok(true);
            }
            WorkloadPhase::Failed => {}
            WorkloadPhase::Lost => {
                if let Some(handle) = record.vm_handle.as_deref() {
                    if matches!(self.engine.inspect(handle).await, Ok(seen) if seen.running) {
                        return Ok(false);
                    }
                }
            }
            _ => return Ok(false),
        }
        self.state.retire_workload(workload_id)?;
        // a record without a handle is removed by its key, and a shutdown that fails
        // does not stop the remove.
        match record.vm_handle.clone() {
            Some(handle) => {
                if let Err(error) = self.shut_down(&handle).await {
                    warn!(%workload_id, %handle, %error, "shutdown failed; the VM is removed instead");
                }
                match self.remove_recorded(workload_id, &handle).await {
                    Ok(()) | Err(ExecutorError::NotFound(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            // without a recorded handle, only a VM whose key names this workload is removed.
            None => self.remove_unrecorded(workload_id).await?,
        }
        record.vm_handle = None;
        record.rate_limited = false;
        record.phase = WorkloadPhase::Stopped;
        self.state.store_workload(&record)?;
        Ok(true)
    }

    /// The VM form of `DockerExecutor::stop_keeping_data`: the VM is shut down
    /// and stays defined, with its disk.
    async fn stop_keeping_data(
        &self,
        workload_id: &str,
        now_unix: i64,
    ) -> Result<bool, ExecutorError> {
        let _guard = self.operation_lock.lock().await;
        let mut record = self.state.workload(workload_id)?;
        self.disown_stale_handle(&mut record)?;
        let stops = record.phase.consumes_capacity() || record.phase == WorkloadPhase::Lost;
        if let (true, Some(handle)) = (stops, record.vm_handle.as_deref()) {
            match self.shut_down(handle).await {
                Ok(()) | Err(ExecutorError::NotFound(_)) => {}
                // VH-hung: a VMM that does not answer is killed, and its folder, slot and tap are kept
                // for the data that stays.
                Err(error) => {
                    warn!(%workload_id, %handle, %error, "shutdown failed; the VMM is killed and the data kept");
                    self.engine.kill(handle).await?;
                }
            }
        }
        if stops && record.vm_handle.is_none() {
            self.stop_unrecorded_proven(workload_id).await?;
        }
        if stops || self.state.kept_until(workload_id)?.is_none() {
            self.state
                .keep_until(workload_id, crate::kept_until(&record, now_unix))?;
        }
        if stops {
            record.phase = WorkloadPhase::Failed;
            self.state.store_workload(&record)?;
            warn!(
                %workload_id,
                lease_id = %record.lease_id,
                "stopped a VM of another chain; its data is kept"
            );
        }
        Ok(stops)
    }

    /// The VM form of `DockerExecutor::stop_keeping_volumes_locked`.
    async fn stop_keeping_volumes(&self, workload_id: &str) -> Result<bool, ExecutorError> {
        let _guard = self.operation_lock.lock().await;
        let mut record = self.state.workload(workload_id)?;
        // a handle another workload's name holds is never shut down.
        self.disown_stale_handle(&mut record)?;
        let ran = record.phase.consumes_capacity();
        if record.phase.is_over() || record.phase == WorkloadPhase::Stopping {
            return Ok(false);
        }
        if let Some(handle) = record.vm_handle.clone() {
            match self.shut_down(&handle).await {
                Ok(()) | Err(ExecutorError::NotFound(_)) => {}
                // As stop_keeping_data: a VMM that does not answer is killed, and its data stays.
                Err(error) => {
                    warn!(%workload_id, %handle, %error, "shutdown failed; the VMM is killed and the volumes kept");
                    self.engine.kill(&handle).await?;
                }
            }
        }
        if record.vm_handle.is_none() {
            self.stop_unrecorded_proven(workload_id).await?;
        }
        record.phase = WorkloadPhase::Failed;
        self.state.store_workload(&record)?;
        if ran {
            info!(%workload_id, "stopped a VM for good; its disk is kept");
        }
        Ok(ran)
    }

    /// What a stop that kept the data, or a failure, left goes.
    async fn remove_kept(&self, workload_id: &str) -> Result<(), ExecutorError> {
        let _guard = self.operation_lock.lock().await;
        let mut record = self.state.workload(workload_id)?;
        self.disown_stale_handle(&mut record)?;
        record.rate_limited = false;
        if let Some(handle) = record.vm_handle.take() {
            // a VM stop_keeping_data already shut down answers a second shutdown with an error. As
            // in stop, that failure is logged and the removal goes on, so the disk and slot are freed.
            if let Err(error) = self.shut_down(&handle).await {
                warn!(%workload_id, %handle, %error, "shutdown failed; the VM is removed instead");
            }
            match self.remove_recorded(workload_id, &handle).await {
                Ok(()) | Err(ExecutorError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        record.phase = WorkloadPhase::Stopped;
        self.state.store_workload(&record)?;
        Ok(())
    }

    /// The stop of a workload this Agent has no record of. A lost or rebuilt state does not
    /// mean that no VM runs, so the VM under the workload's key is shut down when its name file
    /// names this workload and it runs. Its disk is kept: without a record its value is not known.
    async fn stop_unrecorded(&self, workload_id: &str) -> Result<(), ExecutorError> {
        // Only a hyphenated UUID can name a VM of this Agent; any other id is left alone.
        if workload_id.len() != 36 || Uuid::parse_str(workload_id).is_err() {
            return Ok(());
        }
        let key = handle_for_workload(workload_id);
        if self.name_held_by(&key)?.as_deref() != Some(format!("openinfra-{workload_id}").as_str())
        {
            return Ok(());
        }
        match self.engine.inspect(&key).await {
            Err(ExecutorError::NotFound(_)) => return Ok(()),
            Ok(seen) if !seen.running => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
        warn!(%workload_id, handle = %key, "shutting down a VM this Agent has no record of; its disk is kept");
        self.shut_down(&key).await
    }

    /// A stop of a VM whose record has no handle. The VM under the workload's key is shut down only
    /// while its name file names this workload, and only a shutdown that is seen through counts as a
    /// stop: otherwise the error goes up, the record stays as it was, and a resent stop tries again.
    /// Nothing is deleted here, so the disk is kept.
    async fn stop_unrecorded_proven(&self, workload_id: &str) -> Result<(), ExecutorError> {
        let key = handle_for_workload(workload_id);
        if self.name_held_by(&key)?.as_deref() != Some(format!("openinfra-{workload_id}").as_str())
        {
            return Ok(());
        }
        match self.engine.inspect(&key).await {
            Err(ExecutorError::NotFound(_)) => Ok(()),
            Ok(seen) if !seen.running => Ok(()),
            Ok(_) => self.shut_down(&key).await,
            Err(error) => Err(error),
        }
    }

    async fn shut_down(&self, handle: &str) -> Result<(), ExecutorError> {
        self.engine.stop(handle).await?;
        if self.engine.inspect(handle).await?.running {
            return Err(ExecutorError::StateConfirmation(handle.to_string()));
        }
        Ok(())
    }

    /// The VM analog of `DockerExecutor::recover` -- same algorithm
    /// (inspect the real engine's live state on Agent startup, reconcile
    /// persisted `WorkloadPhase` against it), reused as ADR-033 §3
    /// prescribes, operating on `VmEngine::inspect`/`vm_handle` instead
    /// of `ContainerEngine::inspect`/`container_id`, and scoped to
    /// `runtime == Vm` records only so a Docker-workload record recovered
    /// by `DockerExecutor::recover` is never touched twice.
    /// a slot record with no name record and no VM folder is left by a create that stopped
    /// before it named the VM (the slot is written first). No guard or VMM can use that slot, so
    /// a restart frees it instead of keeping it taken forever. A record whose name or folder is
    /// there is left alone.
    fn free_orphan_slots(&self) -> Result<(), ExecutorError> {
        let root = self.settings.vm_sockets_dir.as_path();
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(ExecutorError::Engine(format!(
                    "reading the VM sockets dir for orphan slots: {error}"
                )))
            }
        };
        for entry in entries {
            let path = entry
                .map_err(|error| {
                    ExecutorError::Engine(format!("reading a VM sockets entry: {error}"))
                })?
                .path();
            if path.extension().and_then(|e| e.to_str()) != Some("slot") {
                continue;
            }
            let Some(key) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            // (low): a path that cannot be looked at is held, not absent.
            let held = |path: &std::path::Path| path.try_exists().unwrap_or(true);
            if !cloud_hypervisor::is_vm_key(key)
                || held(&cloud_hypervisor::name_file(root, key))
                || held(&root.join(key))
            {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => info!(%key, "freed the slot of a VM that was never named"),
                Err(error) => {
                    warn!(%key, %error, "could not free the slot of a VM that was never named")
                }
            }
        }
        Ok(())
    }

    /// a VM on disk (a name record) that no workload record holds is seen by nothing. It is
    /// logged with its key, and left for an operator: the Agent never removes it by itself.
    fn report_unrecorded_vms(&self) -> Result<(), ExecutorError> {
        let root = self.settings.vm_sockets_dir.as_path();
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(ExecutorError::Engine(format!(
                    "reading the VM sockets dir for unrecorded VMs: {error}"
                )))
            }
        };
        let held: std::collections::HashSet<String> = self
            .state
            .workloads()?
            .into_iter()
            .filter_map(|record| record.vm_handle)
            .collect();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("name") {
                continue;
            }
            let Some(key) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if cloud_hypervisor::is_vm_key(key) && !held.contains(key) {
                error!(%key, "a VM is on disk with no workload record; it is left alone, and an operator removes it");
            }
        }
        Ok(())
    }

    /// Writes a record that recovery has read, under the operation lock, so that a stop which ran
    /// meanwhile is not written over: a record stopped since it was read is left as it is.
    async fn store_recovered(
        &self,
        record: &WorkloadRecord,
        read_phase: WorkloadPhase,
    ) -> Result<(), ExecutorError> {
        let _guard = self.operation_lock.lock().await;
        match self.state.workload(&record.workload_id) {
            // Written only when the record still has the phase recovery read: a stop, a failure or
            // a shutdown that came meanwhile is not written over.
            Ok(current) if current.phase != read_phase => Ok(()),
            Ok(_) => Ok(self.state.store_workload(record)?),
            Err(LocalStateError::WorkloadNotFound(_)) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn recover(&self) -> Result<(), ExecutorError> {
        self.free_orphan_slots()?;
        self.report_unrecorded_vms()?;
        for mut record in self.state.workloads()? {
            if record.runtime != WorkloadRuntime::Vm || record.phase == WorkloadPhase::Stopped {
                continue;
            }
            let read_phase = record.phase;
            // a workload the Agent has closed (retired, or given up) is stopped, whatever its
            // phase: its lease is over. The lease pass completes the stop, as for a Stopping record.
            if self.state.is_retired(&record.workload_id)? {
                record.phase = WorkloadPhase::Stopping;
                self.store_recovered(&record, read_phase).await?;
                continue;
            }
            // a stop the Agent did not finish stays a stop. The lease pass completes it (as for
            // containers, KC12), so a VM already shut down is removed, and a running one is shut down.
            if record.phase == WorkloadPhase::Stopping {
                continue;
            }
            if let Err(error) = self.disown_stale_handle(&mut record) {
                // a handle that cannot be checked now is not a stop anybody asked for, so nothing
                // is stopped or removed here (the VM and its disk stay). A running or starting VM is
                // Lost until its lease ends; any other phase keeps its own.
                warn!(workload_id = %record.workload_id, %error, "a recorded VM handle cannot be checked; nothing is removed");
                if matches!(
                    record.phase,
                    WorkloadPhase::Running | WorkloadPhase::Starting
                ) {
                    record.phase = WorkloadPhase::Lost;
                    self.store_recovered(&record, read_phase).await?;
                }
                continue;
            }
            let Some(handle) = record.vm_handle.clone() else {
                // An Agent killed between spawn and record can leave a VMM with no handle. Its VM is
                // removed by the name its key holds, so it does not run past its lease.
                {
                    let _guard = self.operation_lock.lock().await;
                    if let Err(error) = self.remove_unrecorded(&record.workload_id).await {
                        // one VM that cannot be cleaned must not stop the Agent from starting,
                        // its other workloads included. It stays Stopping, so the expiry pass and a
                        // stop try again, and recovery goes on with the next record.
                        warn!(workload_id = %record.workload_id, %error, "an orphan VM could not be removed; it is retried");
                        record.phase = WorkloadPhase::Stopping;
                        self.state.store_workload(&record)?;
                        continue;
                    }
                }
                if record.phase.consumes_capacity() {
                    record.phase = WorkloadPhase::Failed;
                    self.store_recovered(&record, read_phase).await?;
                }
                continue;
            };
            // a given-up workload keeps its disk until its term, so it is never set to
            // Stopping here (that removes the disk). A VMM still running is shut down with the disk kept,
            // and a Failed record stays Failed. A failure is logged and the restart goes on: the Control
            // Plane asks again, and the lease end removes the VM.
            if self.state.is_given_up(&record.workload_id)? {
                if let Err(error) = self.stop_keeping_volumes(&record.workload_id).await {
                    warn!(workload_id = %record.workload_id, %error, "a given-up VM could not be stopped at restart; it is kept and retried");
                    if record.phase.consumes_capacity() || record.phase == WorkloadPhase::Lost {
                        record.phase = WorkloadPhase::Lost;
                        self.store_recovered(&record, read_phase).await?;
                    }
                }
                continue;
            }
            match self.engine.inspect(&handle).await {
                Ok(observation) => {
                    if observation.running {
                        // ADR-025 §3 / ADR-033 §5: an Agent restart
                        // between the VM being confirmed running and
                        // rate_limit() completing -- or a tc qdisc lost
                        // out-of-band -- otherwise has no path back to
                        // enforcement, since nothing else in this
                        // codebase periodically reconciles tc rules.
                        // Mirrors DockerExecutor::recover's identical
                        // reconciliation.
                        // the flag is not proof that the limit is in place after a restart,
                        // so it is set again (`tc qdisc replace` is idempotent), as for containers.
                        record.rate_limited = false;
                        self.apply_rate_limit_if_needed(&mut record, &handle).await;
                        record.phase = WorkloadPhase::Running;
                    } else {
                        record.phase = WorkloadPhase::Failed;
                    }
                }
                Err(error) => {
                    warn!(workload_id = %record.workload_id, %error, "persisted VM is unavailable");
                    // As for containers: a record already Failed keeps that phase.
                    if record.phase != WorkloadPhase::Failed {
                        record.phase = WorkloadPhase::Lost;
                    }
                }
            }
            self.store_recovered(&record, read_phase).await?;
        }
        Ok(())
    }

    /// The VM form of `DockerExecutor::recheck_lost`.
    pub async fn recheck_lost(&self) -> Result<Vec<String>, ExecutorError> {
        fn lost_vm(record: &WorkloadRecord) -> Option<&str> {
            if record.runtime != WorkloadRuntime::Vm || record.phase != WorkloadPhase::Lost {
                return None;
            }
            record.vm_handle.as_deref()
        }
        let mut found = Vec::new();
        for seen in self.state.workloads()? {
            let Some(handle) = lost_vm(&seen) else {
                continue;
            };
            // the handle must be this workload's before it is inspected at all.
            if !matches!(self.handle_is_ours(&seen.workload_id, handle), Ok(true)) {
                continue;
            }
            if self.engine.inspect(handle).await.is_err() {
                continue;
            }
            // Read again under the lock: a stop may have been under way.
            let _guard = self.operation_lock.lock().await;
            let mut record = match self.state.workload(&seen.workload_id) {
                Ok(record) => record,
                Err(LocalStateError::WorkloadNotFound(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            // checked again under the lock, before the inspect below.
            if self.disown_stale_handle(&mut record).is_err() {
                continue;
            }
            // Stopped for good: whoever stops it asks again until it is done.
            if self.state.is_given_up(&record.workload_id)?
                || self.state.is_retired(&record.workload_id)?
            {
                continue;
            }
            let Some(handle) = lost_vm(&record).map(str::to_string) else {
                continue;
            };
            let Ok(observation) = self.engine.inspect(&handle).await else {
                continue;
            };
            if observation.running {
                // Its tap device may be a new one.
                record.rate_limited = false;
                self.apply_rate_limit_if_needed(&mut record, &handle).await;
                record.phase = WorkloadPhase::Running;
            } else {
                record.phase = WorkloadPhase::Failed;
            }
            self.state.store_workload(&record)?;
            info!(workload_id = %record.workload_id, phase = ?record.phase, "a lost VM answered again");
            found.push(record.workload_id);
        }
        Ok(found)
    }

    /// The VM analog of `DockerExecutor::enforce_lease_expiry` -- same
    /// algorithm and clock-skew tolerance, reused verbatim per ADR-033
    /// §3 ("already operates purely against WorkloadPhase/lease_end with
    /// no Docker-specific logic in its body; reused verbatim by
    /// VmExecutor with no changes needed to its algorithm"), scoped to
    /// `runtime == Vm` records.
    pub async fn enforce_lease_expiry(
        &self,
        now: SystemTime,
    ) -> Result<Vec<String>, ExecutorError> {
        const CLOCK_SKEW_TOLERANCE_SECS: i64 = 120;
        let now_unix = now
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        let mut stopped = Vec::new();
        for record in self.state.workloads()? {
            if record.runtime != WorkloadRuntime::Vm {
                continue;
            }
            let foreign = self.state.stop_is_confirmed(&record)?;
            // A Failed record without a handle is ended at its term like any other (its
            // unrecorded name, if any, is removed; with none, it is only marked Stopped).
            if record.phase == WorkloadPhase::Stopped {
                continue;
            }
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
                self.remove_kept(&record.workload_id).await
            } else {
                self.stop_at_term(&record.workload_id).await
            };
            match ended {
                Ok(()) => {
                    if foreign {
                        warn!(
                            workload_id = %record.workload_id,
                            lease_id = %record.lease_id,
                            "removed what was kept of a VM of another chain"
                        );
                    } else {
                        info!(
                            workload_id = %record.workload_id,
                            lease_end,
                            now_unix,
                            "VM lease expired while disconnected or connected; stopped locally"
                        );
                    }
                    stopped.push(record.workload_id.clone());
                }
                Err(error) => {
                    warn!(
                        workload_id = %record.workload_id,
                        %error,
                        "failed to stop a VM past its lease_end; will retry on the next tick"
                    );
                }
            }
        }
        self.finish_stops().await;
        Ok(stopped)
    }

    /// completes the stops an Agent restart or a failed remove left in Stopping, on every
    /// lease pass, as the container path does. A failure is logged and retried on the next pass.
    async fn finish_stops(&self) {
        let records = match self.state.workloads() {
            Ok(records) => records,
            Err(error) => {
                warn!(%error, "could not list workloads to finish stops");
                return;
            }
        };
        for record in records {
            if record.runtime != WorkloadRuntime::Vm || record.phase != WorkloadPhase::Stopping {
                continue;
            }
            if let Err(error) = self.stop(&record.workload_id).await {
                warn!(workload_id = %record.workload_id, %error, "a stop has not finished; will retry on the next pass");
            }
        }
    }

    fn map_observation(observation: &VmObservation) -> State {
        if observation.running {
            return State::Running;
        }
        match observation.status.as_str() {
            "created" => State::Created,
            // ADR-033 §6: Cloud Hypervisor's vm.info reports "Shutdown"
            // both for a VM that was cleanly stopped and one that never
            // started -- STATE_COMPLETED matches DockerExecutor's own
            // "exited" mapping, which control-plane's orchestrator
            // already treats as terminal-not-an-error (Issue #17).
            "shutdown" => State::Completed,
            // "paused"/"breakpoint" are real cloud-hypervisor vm.info
            // states this Agent never itself requests (no pause/debug RPC
            // is wired anywhere) but must still map to *something* rather
            // than panic if observed (e.g. an operator drove the VMM
            // directly via its socket). Pending is the same conservative
            // "not confirmed running, not terminal" bucket
            // DockerExecutor::map_observation's fallback arm uses.
            _ => State::Pending,
        }
    }
}

/// ADR-033 §9 / issue #168: converts a wire `DeployRequest` (with
/// `runtime == RUNTIME_VM`) into this crate's own `VmDeployRequest`.
/// Deliberately thin -- only enough parsing to avoid unwrapping a `None`
/// field; range/format validation (vcpus/memory policy ceilings, the
/// https:// scheme, the sha256 hex shape, a positive lease_end) is
/// `VmExecutor::validate`'s job, exactly like `DockerExecutor::deployment`
/// keeps parsing and policy validation together for the container path --
/// this split exists only because the VM path's parsing step doubles as
/// the trait-boundary conversion `agent_api::Executor::deploy` needs and
/// `DockerExecutor::deploy` does not.
impl VmDeployRequest {
    fn try_from_proto(request: &DeployRequest) -> Result<Self, ExecutorError> {
        // ADR-051 Stage 1 delivers secrets to container workloads only: a VM
        // has no secret mount, and running it without the secrets the tenant
        // sealed for it would be a silent partial success.
        if !request.secrets.is_empty() {
            return Err(ExecutorError::InvalidRequest(
                "secrets are not supported for VM workloads (ADR-051 Stage 1 covers containers)"
                    .to_string(),
            ));
        }
        // The same for the port rules a tenant attached: nothing applies them to a VM, and one that
        // runs without them is open where its tenant closed it.
        if request.security_context.is_some() {
            return Err(ExecutorError::InvalidRequest(
                "security groups are not supported for VM workloads".to_string(),
            ));
        }
        let vm_spec = request.vm.as_ref().ok_or_else(|| {
            ExecutorError::InvalidRequest(
                "vm spec is required for a VM-flavored DeployRequest".to_string(),
            )
        })?;
        let limits = request.limits.as_ref().ok_or_else(|| {
            ExecutorError::InvalidRequest("resource limits are required".to_string())
        })?;
        // A VM's vcpu count has no fractional analog the way Docker's
        // NanoCPUs does -- limits.cpu_cores is reused rather than adding
        // a duplicate integer field (see agent.proto's DeployRequest.vm
        // doc comment), so it must itself already be a positive whole
        // number here.
        // ADR-054 §5: VM GPU passthrough (VFIO) is out of scope; refuse
        // rather than boot a VM without the GPU it asked for.
        if limits.gpu_count != 0 {
            return Err(ExecutorError::InvalidRequest(
                "GPUs are not supported for VM workloads".to_string(),
            ));
        }
        if !limits.cpu_cores.is_finite()
            || limits.cpu_cores <= 0.0
            || limits.cpu_cores.fract() != 0.0
            || limits.cpu_cores > u32::MAX as f32
        {
            return Err(ExecutorError::InvalidRequest(
                "a VM's vcpu count (limits.cpu_cores) must be a positive whole number".to_string(),
            ));
        }
        let lease_end = request
            .lease_end
            .as_ref()
            .ok_or_else(|| ExecutorError::InvalidRequest("lease_end is required".to_string()))?;
        Ok(VmDeployRequest {
            workload_id: request.workload_id.clone(),
            lease_id: request.lease_id.clone(),
            vcpus: limits.cpu_cores as u32,
            memory_mb: limits.memory_mb,
            vm_image_url: vm_spec.vm_image_url.clone(),
            vm_image_sha256: vm_spec.vm_image_sha256.clone(),
            lease_end: lease_end.seconds,
            egress_mbps: limits.egress_mbps,
        })
    }
}

/// ADR-033 §9 / issue #168 point 3: `VmExecutor` implementing
/// `agent_api::Executor`, mirroring `DockerExecutor`'s own impl of the
/// same trait -- this is what makes `VmExecutor` reachable from the gRPC
/// server at all (via `agent_executor::RoutingExecutor`, see this crate's
/// `lib.rs`). Note this does not shadow or conflict with `VmExecutor`'s
/// own inherent `deploy`/`stop` methods above (which take this module's
/// internal `VmDeployRequest`/`&str` types): Rust always resolves a
/// method call to an inherent method over a trait method when both share
/// a name, so every direct call in this module and its tests keeps
/// calling the inherent methods unchanged; only a caller going through
/// `dyn Executor` (agent-api's gRPC server, via `RoutingExecutor`) reaches
/// this impl.
#[async_trait]
impl Executor for VmExecutor {
    async fn deploy(&self, req: DeployRequest) -> anyhow::Result<String> {
        let vm_request = VmDeployRequest::try_from_proto(&req)?;
        self.deploy(vm_request).await.map_err(Into::into)
    }

    async fn stop(&self, workload_id: &str) -> anyhow::Result<()> {
        self.stop(workload_id).await.map_err(Into::into)
    }

    async fn stop_at_term(&self, workload_id: &str) -> anyhow::Result<()> {
        self.stop_at_term(workload_id).await.map_err(Into::into)
    }

    async fn stop_keeping_volumes(&self, workload_id: &str) -> anyhow::Result<bool> {
        self.stop_keeping_volumes(workload_id)
            .await
            .map_err(Into::into)
    }

    async fn retire(&self, workload_id: &str) -> anyhow::Result<bool> {
        self.retire(workload_id).await.map_err(Into::into)
    }

    async fn get_status(&self, workload_id: &str) -> anyhow::Result<WorkloadStatus> {
        let record = self.state.workload(workload_id)?;
        if record.phase == WorkloadPhase::Stopped {
            // Mirrors DockerExecutor::get_status's identical short-circuit
            // (Issue #17): stop() already removed the VM but deliberately
            // leaves the stale vm_handle on the record, so inspecting it
            // here would fail against an already-deleted VM.
            return Ok(WorkloadStatus {
                state: State::Completed as i32,
                details: "stopped".to_string(),
            });
        }
        // a handle another workload's name holds is answered as no VM at all.
        let owned = match record.vm_handle.as_deref() {
            Some(handle) => self.handle_is_ours(workload_id, handle)?,
            None => false,
        };
        let Some(handle) = record.vm_handle.filter(|_| owned) else {
            // Mirrors DockerExecutor::get_status's identical "no
            // container/VM yet" case -- the normal state between
            // reserve_workload and the engine actually creating the VM,
            // including a first create() attempt that failed.
            return Ok(WorkloadStatus {
                state: State::Deploying as i32,
                details: "no VM yet".to_string(),
            });
        };
        let observation = self.engine.inspect(&handle).await?;
        Ok(WorkloadStatus {
            state: Self::map_observation(&observation) as i32,
            details: format!("Cloud Hypervisor state: {}", observation.status),
        })
    }

    /// The VM form of `DockerExecutor::usage_summary`, with the same rules: one sample at a time per
    /// workload, nothing counted for a failed or lost workload, and a new baseline when it comes
    /// back. CPU and egress are measured from the host; memory and disk are the VM's sizes over the
    /// time it runs (ADR-078 Amendment 3).
    async fn usage_summary(
        &self,
        workload_id: &str,
        now: u64,
        max_period_seconds: u64,
    ) -> anyhow::Result<UsageSample> {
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
        // Usage counts up to the last real sample, never for time after a failure. Without its
        // meters, a workload that recovers starts from a new baseline and the gap is not billed.
        let measured = !matches!(
            record.phase,
            WorkloadPhase::Failed | WorkloadPhase::Lost | WorkloadPhase::Stopped
        );
        if !measured {
            self.usage_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(workload_id);
            self.network_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(workload_id);
        }
        // A key that holds another workload's name is another VM: its usage is not ours.
        let handle = match record.vm_handle.as_deref().filter(|_| measured) {
            Some(handle) => match self.handle_is_ours(workload_id, handle) {
                Ok(true) => Some(handle),
                Ok(false) => None,
                Err(error) => {
                    warn!(workload_id, error = %error, "VM key not checked; billing deferred to the next sample");
                    None
                }
            },
            None => None,
        };
        // Host-side readings only (never the guest's own report): the VMM process's CPU time and
        // the tap's counters, the same egress the container path bills. A reading that fails or
        // is ambiguous is left out, so nothing is billed for it and the next reading catches up.
        let (reading, egress_bytes) = match handle {
            Some(handle) => {
                let reading = match self.engine.vmm_reading(handle).await {
                    Ok(Some(reading)) => Some(reading),
                    Ok(None) => {
                        if record.phase == WorkloadPhase::Running {
                            warn!(workload_id, "NOT PAID: no single VMM process fits this running VM, so its CPU is not charged");
                        }
                        None
                    }
                    Err(error) => {
                        warn!(workload_id, error = %error, "VM CPU sample failed; billing deferred to the next sample");
                        None
                    }
                };
                let egress = match self.engine.bandwidth(handle).await {
                    Ok(bandwidth) => Some(bandwidth.egress_bytes_total),
                    Err(error) => {
                        warn!(workload_id, error = %error, "VM egress sample failed; billing deferred to the next sample");
                        None
                    }
                };
                (reading, egress)
            }
            None => (None, None),
        };
        // Memory and disk count from one running reading to the next: the workload is Running, the
        // key is its own, and the VM itself says it runs (ADR-078 Amendment 3).
        let running = match (handle, reading) {
            (Some(handle), Some(reading))
                if record.phase == WorkloadPhase::Running
                    && self.vm_runs(workload_id, handle).await =>
            {
                Some((handle, reading))
            }
            _ => None,
        };
        // The span between readings comes from the host's monotonic clock, never the wall clock.
        let mono = (self.usage_clock)(now);
        let sizes = match running {
            Some((handle, reading)) => {
                let (memory, disk) = self.billed_sizes(handle, &record.lease_id).await;
                Some((reading.start_ticks, memory, disk))
            }
            None => None,
        };
        let hz = usage::clock_ticks_per_second();
        let totals = {
            let mut meters = self
                .usage_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut network_meters = self
                .network_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut starts = self
                .vmm_starts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut size_meters = self
                .vm_sizes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // A different start time is a new VMM process after a restart: its counter starts
            // again, so the meter starts a new baseline and bills nothing for the gap.
            if let Some(reading) = reading {
                if starts
                    .get(workload_id)
                    .is_some_and(|previous| *previous != reading.start_ticks)
                {
                    meters.remove(workload_id);
                }
            }
            let observed = match (reading, hz) {
                (Some(reading), Some(hz)) => {
                    let cpu_ns = u64::try_from(usage::ticks_to_nanos(reading.cpu_ticks, hz))
                        .unwrap_or(u64::MAX);
                    // The CPU counter only: a VM's memory is in `size_meters`.
                    Some(usage_meter::observe(
                        meters.get(workload_id).copied(),
                        mono,
                        cpu_ns,
                        None,
                    ))
                }
                _ => None,
            };
            let sized = sizes.map(|(start_ticks, memory, disk)| {
                observe_sizes(
                    size_meters.get(workload_id).copied(),
                    start_ticks,
                    mono,
                    memory,
                    disk,
                )
            });
            // Any other reading ends the span, also when the totals below cannot be stored.
            if sized.is_none() {
                size_meters.remove(workload_id);
            }
            let egress = egress_bytes.map(|bytes| {
                usage_meter::observe_egress(network_meters.get(workload_id).copied(), bytes)
            });
            let usage = observed.map_or_else(Default::default, |(_, usage)| usage);
            // The meters move only once the usage is in the totals, as the container path does.
            let totals = self.state.add_metering_usage(
                workload_id,
                &record.lease_id,
                agent_core::local_state::UsageTotals {
                    cpu_core_seconds: usage.cpu_core_seconds,
                    ram_mb_seconds: sized.map_or(0, |(_, mb_seconds, _)| mb_seconds),
                    storage_gb_seconds: sized.map_or(0, |(_, _, gb_seconds)| gb_seconds),
                    network_egress_mb: egress.map_or(0, |(_, mb)| mb),
                    ..Default::default()
                },
            )?;
            if let Some((meter, _)) = observed {
                meters.insert(workload_id.to_string(), meter);
            }
            if let Some((meter, _, _)) = sized {
                size_meters.insert(workload_id.to_string(), meter);
            }
            if let Some((meter, _)) = egress {
                network_meters.insert(workload_id.to_string(), meter);
            }
            if let Some(reading) = reading {
                starts.insert(workload_id.to_string(), reading.start_ticks);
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
}

#[cfg(test)]
mod agent_path_proof;

#[cfg(test)]
mod tests {
    #[cfg(test)]
    mod vm_usage_tests {
        use super::*;

        const MB: u64 = 1024 * 1024;

        /// The test VM says it runs and its workload is Running: the state a live VM is read in.
        fn mark_running(engine: &FakeVmEngine, vm_executor: &VmExecutor, workload_id: &str) {
            let mut record = vm_executor.state.workload(workload_id).expect("record");
            let handle = record.vm_handle.clone().expect("handle");
            engine.observations.lock().unwrap().insert(
                handle.clone(),
                VmObservation {
                    running: true,
                    status: "running".to_string(),
                },
            );
            // The key the real engine writes beside the VM when it is created.
            std::fs::write(
                cloud_hypervisor::name_file(&vm_executor.settings.vm_sockets_dir, &handle),
                format!("openinfra-{workload_id}"),
            )
            .expect("name file");
            record.phase = WorkloadPhase::Running;
            vm_executor.state.store_workload(&record).expect("store");
        }

        /// A fixed answer from the chain for the ordered storage, in GB.
        struct FixedOrdered(Option<u64>);

        #[async_trait]
        impl OrderedStorage for FixedOrdered {
            async fn ordered_storage_gb(&self, _lease_id: u64) -> Result<Option<u64>, String> {
                Ok(self.0)
            }
        }

        /// Deploys one VM, then asks for a usage statement once per step, with each step's readings.
        async fn usage_samples(
            readings: Vec<Option<usage::VmmReading>>,
            egress: Vec<u64>,
        ) -> Vec<UsageSample> {
            usage_samples_ordered(readings, egress, Some(1)).await
        }

        async fn usage_samples_ordered(
            readings: Vec<Option<usage::VmmReading>>,
            egress: Vec<u64>,
            ordered: Option<u64>,
        ) -> Vec<UsageSample> {
            let directory = tempfile::tempdir().expect("directory");
            let cache = tempfile::tempdir().expect("cache");
            let engine = Arc::new(FakeVmEngine::default());
            let (bytes, digest) = image_fixture();
            let vm_executor = executor(
                engine.clone(),
                directory.path(),
                bytes,
                4,
                cache.path().to_path_buf(),
            );
            let workload = Uuid::new_v4();
            vm_executor
                .deploy(request(workload, Uuid::new_v4(), &digest))
                .await
                .expect("deploy");
            let steps = readings.len();
            assert_eq!(egress.len(), steps);
            mark_running(&engine, &vm_executor, &workload.to_string());
            let mut vm_executor = vm_executor;
            vm_executor.ordered = Some(Arc::new(FixedOrdered(ordered)));
            engine.vmm_readings.lock().unwrap().extend(readings);
            engine.egress_totals.lock().unwrap().extend(egress);
            let mut samples = Vec::new();
            for step in 0..steps {
                let now = 1_000 + 60 * step as u64;
                samples.push(
                    vm_executor
                        .usage_summary(&workload.to_string(), now, 3600)
                        .await
                        .expect("usage statement"),
                );
            }
            samples
        }

        fn reading(hz: u64, start_ticks: u64, seconds: u64) -> Option<usage::VmmReading> {
            Some(usage::VmmReading {
                pid: 4242,
                start_ticks,
                cpu_ticks: hz * seconds,
            })
        }

        #[tokio::test]
        async fn vm_cpu_and_egress_are_billed_from_host_readings_through_the_statement() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let samples = usage_samples(
                vec![reading(hz, 10, 2), reading(hz, 10, 5)],
                vec![0, 5 * MB],
            )
            .await;
            // The first reading only sets the baseline; the second bills the 3 s and 5 MB since.
            assert_eq!(samples[0].cpu_core_seconds, 0);
            assert_eq!(samples[1].cpu_core_seconds, 3);
            assert_eq!(samples[1].network_egress_mb, 5);
            // The configured memory is billed for the 60 s span: 1024 MB * 60 s (ADR-078 Amendment 3).
            assert_eq!(samples[1].ram_mb_seconds, 1024 * 60);
        }

        #[tokio::test]
        async fn a_vm_gone_between_readings_is_billed_once_not_twice() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let samples = usage_samples(
                vec![reading(hz, 10, 2), None, reading(hz, 10, 4)],
                vec![0, 0, 0],
            )
            .await;
            assert_eq!(samples[1].cpu_core_seconds, 0, "no reading, nothing billed");
            // Seconds 2 to 4 are billed once when the VM is seen again; the gap is not counted twice.
            assert_eq!(samples[2].cpu_core_seconds, 2);
        }

        #[tokio::test]
        async fn a_running_vm_bills_its_configured_memory_and_disk_per_span() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            // The test VM is deployed with 1024 MB of memory and a 1 MiB disk; samples are 60 s apart.
            let samples =
                usage_samples(vec![reading(hz, 10, 2), reading(hz, 10, 2)], vec![0, 0]).await;
            assert_eq!(
                samples[0].ram_mb_seconds, 0,
                "the first sample only sets the baseline"
            );
            assert_eq!(samples[0].storage_gb_seconds, 0);
            assert_eq!(samples[1].ram_mb_seconds, 1024 * 60);
            // The fixture image is 1 MiB, so its disk is 1 MiB * 60 s: under one whole GB-second.
            assert_eq!(samples[1].storage_gb_seconds, 0);
            // An idle VM still bills its memory: its CPU did not move, but its VMM was there.
            assert_eq!(samples[1].cpu_core_seconds, 0);
        }

        #[tokio::test]
        async fn a_vm_not_running_bills_no_memory_or_disk() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let samples = usage_samples(
                vec![reading(hz, 10, 2), None, reading(hz, 10, 2)],
                vec![0, 0, 0],
            )
            .await;
            assert_eq!(samples[1].ram_mb_seconds, 0);
            assert_eq!(samples[1].storage_gb_seconds, 0);
            // The span from the missing reading to the next one is not billed at all.
            assert_eq!(samples[2].ram_mb_seconds, 0);
            assert_eq!(samples[2].storage_gb_seconds, 0);
        }

        #[test]
        fn an_image_above_a_known_order_is_refused_and_an_unknown_one_never_is() {
            let gib = 1u64 << 30;
            // MU44: above the known order, by one byte.
            assert!(image_exceeds_order(gib + 1, Some(1)));
            // Exactly the order is not above it.
            assert!(!image_exceeds_order(gib, Some(1)));
            // An unknown or zero order never refuses.
            assert!(!image_exceeds_order(10 * gib, None));
            assert!(!image_exceeds_order(10 * gib, Some(0)));
        }

        #[test]
        fn billed_disk_is_the_smaller_of_the_real_and_the_ordered_size() {
            // Real 1 MiB, ordered 2 GB: the real disk.
            assert_eq!(billed_disk_bytes(1 << 20, Some(2)), 1 << 20);
            // Real 3 GiB, ordered 2 GB: the ordered size.
            assert_eq!(billed_disk_bytes(3 << 30, Some(2)), 2 << 30);
            // Unknown or zero order: no disk, never a guess.
            assert_eq!(billed_disk_bytes(3 << 30, None), 0);
            assert_eq!(billed_disk_bytes(3 << 30, Some(0)), 0);
        }

        #[tokio::test]
        async fn an_unknown_order_bills_memory_but_no_disk() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let samples = usage_samples_ordered(
                vec![reading(hz, 10, 2), reading(hz, 10, 2)],
                vec![0, 0],
                None,
            )
            .await;
            assert_eq!(samples[1].ram_mb_seconds, 1024 * 60, "memory is billed");
            assert_eq!(samples[1].storage_gb_seconds, 0, "no order, no disk");
        }

        #[tokio::test]
        async fn a_read_order_is_kept_with_the_vm_for_a_restart() {
            let directory = tempfile::tempdir().expect("directory");
            let cache = tempfile::tempdir().expect("cache");
            let engine = Arc::new(FakeVmEngine::default());
            let (bytes, digest) = image_fixture();
            let mut vm_executor = executor(
                engine.clone(),
                directory.path(),
                bytes,
                4,
                cache.path().to_path_buf(),
            );
            let workload = Uuid::new_v4();
            vm_executor
                .deploy(request(workload, Uuid::new_v4(), &digest))
                .await
                .expect("deploy");
            // Leases are numeric on chain: the order is read for lease 7.
            let mut record = vm_executor
                .state
                .workload(&workload.to_string())
                .expect("record");
            record.lease_id = "7".to_string();
            vm_executor.state.store_workload(&record).expect("store");
            mark_running(&engine, &vm_executor, &workload.to_string());
            vm_executor.ordered = Some(Arc::new(FixedOrdered(Some(2))));
            let handle = vm_executor
                .state
                .workload(&workload.to_string())
                .expect("record")
                .vm_handle
                .expect("handle");
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            engine
                .vmm_readings
                .lock()
                .unwrap()
                .extend([reading(hz, 10, 2), reading(hz, 10, 2)]);
            engine.egress_totals.lock().unwrap().extend([0, 0]);
            for step in 0..2u64 {
                vm_executor
                    .usage_summary(&workload.to_string(), 1_000 + 60 * step, 3600)
                    .await
                    .expect("usage");
            }
            let record = std::fs::read_to_string(
                vm_executor
                    .settings
                    .vm_sockets_dir
                    .join(format!("{handle}.resources")),
            )
            .expect("resources");
            assert!(
                record.trim_end().ends_with(" 2"),
                "the read order is kept: {record}"
            );
        }

        #[tokio::test]
        async fn a_restarted_vmm_starts_a_new_baseline_and_bills_no_gap() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let samples = usage_samples(
                vec![
                    reading(hz, 10, 2),
                    reading(hz, 10, 5),
                    // A new process (a new start time) whose CPU counter starts again.
                    reading(hz, 11, 1),
                    reading(hz, 11, 3),
                ],
                vec![0, 0, 0, 0],
            )
            .await;
            assert_eq!(samples[1].cpu_core_seconds, 3);
            // The restart sets a baseline at 1 s and bills nothing for the gap before it.
            assert_eq!(samples[2].cpu_core_seconds, 3);
            assert_eq!(samples[3].cpu_core_seconds, 5);
        }

        // The escrow watch, the partial statements and the Control Plane can ask at the same time.
        #[tokio::test]
        async fn two_samples_at_once_do_not_bill_the_same_time_twice() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let (_directory, _cache, engine, vm_executor, _key, request) =
                stale_key_record(WorkloadPhase::Running, true).await;
            own_handle(&vm_executor, &request.workload_id);
            mark_running(&engine, &vm_executor, request.workload_id.as_str());
            let id = request.workload_id.as_str();
            engine.vmm_readings.lock().unwrap().extend([
                reading(hz, 10, 2),
                reading(hz, 10, 3),
                reading(hz, 10, 5),
                reading(hz, 10, 5),
            ]);
            engine.egress_totals.lock().unwrap().extend([0; 4]);
            // The older reading of the two answers last.
            engine.vmm_reading_delays.lock().unwrap().extend([
                std::time::Duration::ZERO,
                std::time::Duration::from_millis(100),
            ]);
            vm_executor
                .usage_summary(id, 1_000, 3600)
                .await
                .expect("baseline");
            let (first, second) = tokio::join!(
                vm_executor.usage_summary(id, 1_060, 3600),
                vm_executor.usage_summary(id, 1_061, 3600)
            );
            first.expect("first");
            second.expect("second");
            let last = vm_executor
                .usage_summary(id, 1_120, 3600)
                .await
                .expect("last");
            assert_eq!(last.cpu_core_seconds, 3, "seconds 2 to 5, once");
        }

        #[tokio::test]
        async fn a_lost_vm_is_not_billed_and_starts_again_from_a_new_baseline() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let (_directory, _cache, engine, vm_executor, _key, request) =
                stale_key_record(WorkloadPhase::Running, true).await;
            own_handle(&vm_executor, &request.workload_id);
            mark_running(&engine, &vm_executor, request.workload_id.as_str());
            let id = request.workload_id.as_str();
            engine.vmm_readings.lock().unwrap().extend([
                reading(hz, 10, 2),
                reading(hz, 10, 9),
                reading(hz, 10, 10),
            ]);
            engine
                .egress_totals
                .lock()
                .unwrap()
                .extend([0, 5 * MB, 6 * MB]);
            vm_executor
                .usage_summary(id, 1_000, 3600)
                .await
                .expect("baseline");
            set_phase(&vm_executor, id, WorkloadPhase::Lost);
            let lost = vm_executor
                .usage_summary(id, 1_060, 3600)
                .await
                .expect("lost");
            assert_eq!((lost.cpu_core_seconds, lost.network_egress_mb), (0, 0));
            set_phase(&vm_executor, id, WorkloadPhase::Running);
            let back = vm_executor
                .usage_summary(id, 1_120, 3600)
                .await
                .expect("back");
            assert_eq!((back.cpu_core_seconds, back.network_egress_mb), (0, 0));
            let next = vm_executor
                .usage_summary(id, 1_180, 3600)
                .await
                .expect("next");
            assert_eq!((next.cpu_core_seconds, next.network_egress_mb), (1, 1));
        }

        #[tokio::test]
        async fn the_usage_of_another_workloads_vm_is_never_read() {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            let (_directory, _cache, engine, vm_executor, _key, request) =
                stale_key_record(WorkloadPhase::Running, true).await;
            let id = request.workload_id.as_str();
            engine
                .vmm_readings
                .lock()
                .unwrap()
                .extend([reading(hz, 10, 2), reading(hz, 10, 9)]);
            engine.egress_totals.lock().unwrap().extend([0, 5 * MB]);
            for now in [1_000, 1_060] {
                let sample = vm_executor
                    .usage_summary(id, now, 3600)
                    .await
                    .expect("statement");
                assert_eq!((sample.cpu_core_seconds, sample.network_egress_mb), (0, 0));
            }
            assert_eq!(engine.vmm_readings.lock().unwrap().len(), 2, "never asked");
        }

        /// One running VM with 1024 MB of memory, a real disk of 3 GiB and 2 GB ordered.
        async fn sized_vm() -> (
            (tempfile::TempDir, tempfile::TempDir),
            Arc<FakeVmEngine>,
            VmExecutor,
            String,
            String,
        ) {
            let (directory, cache, engine, vm_executor, _key, request) =
                stale_key_record(WorkloadPhase::Running, true).await;
            let id = request.workload_id;
            own_handle(&vm_executor, &id);
            mark_running(&engine, &vm_executor, &id);
            let handle = handle_for_workload(&id);
            let root = &vm_executor.settings.vm_sockets_dir;
            write_vm_resources(root, &handle, 1024, 3 << 30, Some(2));
            ((directory, cache), engine, vm_executor, id, handle)
        }

        /// The memory and disk totals after one more statement.
        async fn sizes(
            engine: &FakeVmEngine,
            vm_executor: &VmExecutor,
            id: &str,
            now: u64,
            start_ticks: u64,
        ) -> (u64, u64) {
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            {
                let mut readings = engine.vmm_readings.lock().unwrap();
                readings.clear();
                readings.push_back(reading(hz, start_ticks, 2));
            }
            engine.egress_totals.lock().unwrap().push_back(0);
            let sample = vm_executor
                .usage_summary(id, now, 3600)
                .await
                .expect("statement");
            (sample.ram_mb_seconds, sample.storage_gb_seconds)
        }

        const MINUTE: (u64, u64) = (1024 * 60, 2 * 60);

        #[tokio::test]
        async fn a_shut_down_vm_whose_vmm_is_alive_bills_no_memory_and_no_disk() {
            let (_dirs, engine, vm_executor, id, handle) = sized_vm().await;
            assert_eq!(sizes(&engine, &vm_executor, &id, 1_000, 10).await, (0, 0));
            assert_eq!(sizes(&engine, &vm_executor, &id, 1_060, 10).await, MINUTE);
            let shown = |running: bool| {
                engine
                    .observations
                    .lock()
                    .unwrap()
                    .get_mut(&handle)
                    .expect("the VM")
                    .running = running;
            };
            shown(false);
            assert_eq!(sizes(&engine, &vm_executor, &id, 1_120, 10).await, MINUTE);
            shown(true);
            assert_eq!(sizes(&engine, &vm_executor, &id, 1_180, 10).await, MINUTE);
            let after = sizes(&engine, &vm_executor, &id, 1_240, 10).await;
            assert_eq!(after, (2 * MINUTE.0, 2 * MINUTE.1));
        }

        #[tokio::test]
        async fn a_failed_or_lost_vm_and_a_new_vmm_start_a_new_span() {
            let (_dirs, engine, vm_executor, id, _handle) = sized_vm().await;
            sizes(&engine, &vm_executor, &id, 1_000, 10).await;
            for (at, phase) in [(1_060, WorkloadPhase::Lost), (1_180, WorkloadPhase::Failed)] {
                set_phase(&vm_executor, &id, phase);
                assert_eq!(sizes(&engine, &vm_executor, &id, at, 10).await, (0, 0));
                set_phase(&vm_executor, &id, WorkloadPhase::Running);
                let back = sizes(&engine, &vm_executor, &id, at + 60, 10).await;
                assert_eq!(back, (0, 0), "the gap is not billed");
            }
            // A new start time is a new run.
            assert_eq!(sizes(&engine, &vm_executor, &id, 1_300, 11).await, (0, 0));
            assert_eq!(sizes(&engine, &vm_executor, &id, 1_360, 11).await, MINUTE);
            // The Agent restarts: its meters are gone, its totals and the VM's record stay.
            vm_executor.vm_sizes.lock().unwrap().clear();
            assert_eq!(sizes(&engine, &vm_executor, &id, 9_000, 11).await, MINUTE);
            let after = sizes(&engine, &vm_executor, &id, 9_060, 11).await;
            assert_eq!(after, (2 * MINUTE.0, 2 * MINUTE.1));
        }

        #[tokio::test]
        async fn a_wall_clock_moved_by_a_day_bills_only_the_time_that_passed() {
            let (_dirs, engine, mut vm_executor, id, _handle) = sized_vm().await;
            let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let host = Arc::clone(&clock);
            vm_executor.usage_clock =
                Arc::new(move |_| host.load(std::sync::atomic::Ordering::SeqCst));
            sizes(&engine, &vm_executor, &id, 1_000, 10).await;
            clock.store(60, std::sync::atomic::Ordering::SeqCst);
            let after = sizes(&engine, &vm_executor, &id, 1_060 + 86_400, 10).await;
            assert_eq!(after, MINUTE);
        }

        #[tokio::test]
        async fn two_statements_at_once_bill_the_memory_and_disk_of_a_span_once() {
            let (_dirs, engine, vm_executor, id, _handle) = sized_vm().await;
            sizes(&engine, &vm_executor, &id, 1_000, 10).await;
            let hz = usage::clock_ticks_per_second().expect("clock ticks");
            engine
                .vmm_readings
                .lock()
                .unwrap()
                .extend([reading(hz, 10, 2), reading(hz, 10, 2)]);
            engine.egress_totals.lock().unwrap().extend([0, 0]);
            // The older reading of the two answers last.
            engine
                .vmm_reading_delays
                .lock()
                .unwrap()
                .push_back(std::time::Duration::from_millis(100));
            let (first, second) = tokio::join!(
                vm_executor.usage_summary(&id, 1_060, 3600),
                vm_executor.usage_summary(&id, 1_060, 3600)
            );
            first.expect("first");
            let second = second.expect("second");
            assert_eq!((second.ram_mb_seconds, second.storage_gb_seconds), MINUTE);
        }

        #[tokio::test]
        async fn a_vm_without_its_size_record_bills_neither() {
            let (_dirs, engine, vm_executor, id, handle) = sized_vm().await;
            let root = &vm_executor.settings.vm_sockets_dir;
            std::fs::remove_file(cloud_hypervisor::resources_file(root, &handle)).expect("removed");
            sizes(&engine, &vm_executor, &id, 1_000, 10).await;
            assert_eq!(sizes(&engine, &vm_executor, &id, 1_060, 10).await, (0, 0));
        }

        #[tokio::test]
        async fn a_deploy_refuses_an_image_above_the_known_order_and_keeps_a_known_order() {
            for (image_gib, accepted) in [(3u64, false), (2, true)] {
                let directory = tempfile::tempdir().expect("directory");
                let cache = tempfile::tempdir().expect("cache");
                let engine = Arc::new(FakeVmEngine::default());
                let (mut bytes, _) = image_fixture();
                bytes[24..32].copy_from_slice(&(image_gib << 30).to_be_bytes());
                let digest = sha256_hex(&bytes);
                let mut vm_executor = executor(
                    engine.clone(),
                    directory.path(),
                    bytes,
                    4,
                    cache.path().to_path_buf(),
                );
                vm_executor.settings.vm_disk_limit_bytes = 3 << 30;
                std::fs::create_dir_all(&vm_executor.settings.vm_sockets_dir).expect("root");
                vm_executor.ordered = Some(Arc::new(FixedOrdered(Some(2))));
                let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
                request.lease_id = "7".to_string();
                match vm_executor.deploy(request).await {
                    Ok(handle) => {
                        assert!(accepted, "{image_gib} GiB for 2 GB ordered");
                        let root = &vm_executor.settings.vm_sockets_dir;
                        assert_eq!(
                            read_vm_resources(root, &handle),
                            Some((1024, image_gib << 30, Some(2)))
                        );
                    }
                    Err(error) => {
                        assert!(!accepted, "{image_gib} GiB for 2 GB ordered: {error}");
                        let text = error.to_string();
                        assert!(text.contains("above the ordered storage of 2 GB"), "{text}");
                        assert!(engine.created.lock().unwrap().is_empty());
                    }
                }
            }
        }

        /// Gives the record a key that no other workload's name holds.
        fn own_handle(vm_executor: &VmExecutor, workload_id: &str) {
            let mut record = vm_executor.state.workload(workload_id).expect("record");
            record.vm_handle = Some(handle_for_workload(workload_id));
            vm_executor.state.store_workload(&record).expect("store");
        }
    }

    use super::*;
    use sha2::Sha256 as ShaHasher;
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct FakeVmEngine {
        created: StdMutex<Vec<VmSpec>>,
        started: StdMutex<Vec<String>>,
        stopped: StdMutex<Vec<String>>,
        removed: StdMutex<Vec<String>>,
        killed: StdMutex<Vec<String>>,
        observations: StdMutex<HashMap<String, VmObservation>>,
        next_id: StdMutex<u64>,
        // ADR-033 §5: every rate_limit() call this engine received, in
        // order, as (handle, egress_mbps) -- lets tests assert deploy()/
        // recover() invoked it with exactly the right target and rate (or
        // not at all), mirroring FakeEngine's identical fields for the
        // Docker path.
        rate_limit_calls: StdMutex<Vec<(String, i32)>>,
        // Per-handle configured failure for rate_limit(); absent means
        // succeed.
        rate_limit_failures: StdMutex<HashMap<String, String>>,
        // per-handle configured failure for remove(); absent means succeed.
        remove_failures: StdMutex<HashMap<String, String>>,
        // VM usage readings handed out in order: one per usage_summary call.
        vmm_readings: StdMutex<std::collections::VecDeque<Option<usage::VmmReading>>>,
        egress_totals: StdMutex<std::collections::VecDeque<u64>>,
        // How long each vmm_reading() call takes to answer, in order; absent means at once.
        vmm_reading_delays: StdMutex<std::collections::VecDeque<std::time::Duration>>,
        // Set to make create() / stop() fail.
        fail_create: std::sync::atomic::AtomicBool,
        fail_stop: std::sync::atomic::AtomicBool,
        // set to make kill() fail.
        fail_kill: std::sync::atomic::AtomicBool,
        // set to make start() fail: the VM stays down, or runs although start() failed.
        fail_start: std::sync::atomic::AtomicBool,
        runs_after_a_failed_start: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl VmEngine for FakeVmEngine {
        async fn create(&self, spec: &VmSpec) -> Result<String, ExecutorError> {
            if self.fail_create.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ExecutorError::Engine("create failed".to_string()));
            }
            self.created
                .lock()
                .expect("created lock")
                .push(spec.clone());
            let mut next_id = self.next_id.lock().expect("next id lock");
            *next_id += 1;
            // A key in the real form, so the test double takes the same path as the engine.
            let handle = format!("oinfra{next_id:08x}", next_id = *next_id);
            self.observations.lock().expect("observations lock").insert(
                handle.clone(),
                VmObservation {
                    running: false,
                    status: "created".to_string(),
                },
            );
            Ok(handle)
        }

        async fn start(&self, handle: &str) -> Result<(), ExecutorError> {
            use std::sync::atomic::Ordering::SeqCst;
            self.started
                .lock()
                .expect("started lock")
                .push(handle.to_string());
            let failed = self.fail_start.load(SeqCst);
            if !failed || self.runs_after_a_failed_start.load(SeqCst) {
                self.observations.lock().expect("observations lock").insert(
                    handle.to_string(),
                    VmObservation {
                        running: true,
                        status: "running".to_string(),
                    },
                );
            }
            if failed {
                return Err(ExecutorError::Engine("vm.boot timed out".to_string()));
            }
            Ok(())
        }

        async fn stop(&self, handle: &str) -> Result<(), ExecutorError> {
            if self.fail_stop.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ExecutorError::Engine("VMM busy".to_string()));
            }
            // As the real engine: a VM that is not running answers a second shutdown with an error.
            if self
                .observations
                .lock()
                .expect("observations lock")
                .get(handle)
                .is_some_and(|seen| !seen.running)
            {
                return Err(ExecutorError::Engine("VM is not running".to_string()));
            }
            if !self
                .observations
                .lock()
                .expect("observations lock")
                .contains_key(handle)
            {
                return Err(ExecutorError::NotFound(handle.to_string()));
            }
            self.stopped
                .lock()
                .expect("stopped lock")
                .push(handle.to_string());
            self.observations.lock().expect("observations lock").insert(
                handle.to_string(),
                VmObservation {
                    running: false,
                    status: "shutdown".to_string(),
                },
            );
            Ok(())
        }

        async fn inspect(&self, handle: &str) -> Result<VmObservation, ExecutorError> {
            self.observations
                .lock()
                .expect("observations lock")
                .get(handle)
                .cloned()
                .ok_or_else(|| ExecutorError::Engine("VM not found".to_string()))
        }

        async fn remove(&self, handle: &str) -> Result<(), ExecutorError> {
            if let Some(message) = self
                .remove_failures
                .lock()
                .expect("remove failures lock")
                .get(handle)
            {
                return Err(ExecutorError::Engine(message.clone()));
            }
            self.removed
                .lock()
                .expect("removed lock")
                .push(handle.to_string());
            Ok(())
        }

        async fn kill(&self, handle: &str) -> Result<(), ExecutorError> {
            if self.fail_kill.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ExecutorError::Engine("VMM cannot be killed".to_string()));
            }
            self.killed
                .lock()
                .expect("killed lock")
                .push(handle.to_string());
            Ok(())
        }

        async fn bandwidth(&self, _handle: &str) -> Result<WorkloadBandwidth, ExecutorError> {
            match self.egress_totals.lock().unwrap().pop_front() {
                Some(egress_bytes_total) => Ok(WorkloadBandwidth {
                    ingress_bytes_total: 0,
                    egress_bytes_total,
                    window_started_at: SystemTime::now(),
                }),
                None => Err(ExecutorError::Engine(
                    "bandwidth not configured in this test".to_string(),
                )),
            }
        }

        async fn vmm_reading(
            &self,
            _handle: &str,
        ) -> Result<Option<usage::VmmReading>, ExecutorError> {
            let reading = self.vmm_readings.lock().unwrap().pop_front().flatten();
            let delay = self.vmm_reading_delays.lock().unwrap().pop_front();
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            Ok(reading)
        }

        async fn rate_limit(&self, handle: &str, egress_mbps: i32) -> Result<(), ExecutorError> {
            self.rate_limit_calls
                .lock()
                .expect("rate limit calls lock")
                .push((handle.to_string(), egress_mbps));
            if let Some(reason) = self
                .rate_limit_failures
                .lock()
                .expect("rate limit failures lock")
                .get(handle)
            {
                return Err(ExecutorError::Engine(reason.clone()));
            }
            Ok(())
        }
    }

    struct FakeImageFetcher {
        bytes: Vec<u8>,
    }

    #[async_trait]
    impl ImageFetcher for FakeImageFetcher {
        async fn fetch_to_file(
            &self,
            _url: &str,
            dest: &std::path::Path,
        ) -> Result<String, ExecutorError> {
            std::fs::write(dest, &self.bytes)
                .map_err(|error| ExecutorError::Engine(format!("fake write: {error}")))?;
            Ok(hex::encode(<[u8; 32]>::from(sha2::Sha256::digest(
                &self.bytes,
            ))))
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = ShaHasher::new();
        hasher.update(bytes);
        hex::encode(<[u8; 32]>::from(hasher.finalize()))
    }

    /// A qcow2 v3 header declaring a 1 MiB virtual size, then filler bytes.
    fn image_fixture() -> (Vec<u8>, String) {
        let mut bytes = vec![0u8; 80];
        bytes[0..4].copy_from_slice(b"QFI\xfb");
        bytes[4..8].copy_from_slice(&3u32.to_be_bytes());
        bytes[24..32].copy_from_slice(&(1u64 << 20).to_be_bytes());
        bytes.extend_from_slice(b"fake qcow2 bytes");
        let digest = sha256_hex(&bytes);
        (bytes, digest)
    }

    fn request(workload_id: Uuid, lease_id: Uuid, digest: &str) -> VmDeployRequest {
        VmDeployRequest {
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            vcpus: 2,
            memory_mb: 1024,
            vm_image_url: "https://example.com/image.qcow2".to_string(),
            vm_image_sha256: digest.to_string(),
            lease_end: 4_102_444_800, // 2100-01-01T00:00:00Z
            egress_mbps: 0,
        }
    }

    fn executor(
        engine: Arc<FakeVmEngine>,
        path: &std::path::Path,
        image_bytes: Vec<u8>,
        max_vm_workloads: usize,
        cache_dir: PathBuf,
    ) -> VmExecutor {
        let settings = ExecutorSettings {
            max_vm_workloads,
            vm_image_cache_dir: cache_dir,
            // A folder of the test's own: the default lies outside the state directory and
            // cannot be created by a non-root test run.
            vm_sockets_dir: path.join("vm-sockets"),
            // Above the fixture's 1 MiB virtual size, and small enough to fit this host's free disk.
            vm_disk_limit_bytes: 1 << 30,
            ..Default::default()
        };
        let mut vm_executor = VmExecutor::with_engine(
            engine,
            // #283: the bounded-wait open lives with the Docker-path test
            // helpers in the crate root's test module; both restart-shaped
            // suites need the same sled lock-release wait.
            crate::tests::open_local_state(path),
            settings,
            Arc::new(FakeImageFetcher { bytes: image_bytes }),
        )
        .expect("executor");
        vm_executor.test_reservation = Some(0);
        // The tests pass their own sample times, so the meters read those times as the clock.
        vm_executor.usage_clock = Arc::new(|now| now);
        vm_executor
    }

    #[tokio::test]
    async fn deploy_is_rejected_explicitly_when_vm_workloads_are_disabled_by_default() {
        // ADR-033 §7's central rollout gate: max_vm_workloads defaults to
        // 0, and a deploy attempt against that default must fail with a
        // specific, identifiable error -- never a silent no-op, and
        // never conflated with an ordinary validation failure.
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        // max_vm_workloads left at ExecutorSettings::default()'s 0.
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 0, cache);

        let result = vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await;

        assert!(matches!(result, Err(ExecutorError::VmDisabled)));
        assert!(
            engine.created.lock().expect("created lock").is_empty(),
            "a disabled VM executor must never reach the engine at all"
        );
    }

    #[tokio::test]
    async fn deploy_rejects_a_mismatched_image_digest_before_ever_calling_the_engine() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, _correct_digest) = image_fixture();
        let wrong_digest = sha256_hex(b"not the image that will actually be fetched");
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);

        let result = vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &wrong_digest))
            .await;

        assert!(result.is_err());
        assert!(
            engine.created.lock().expect("created lock").is_empty(),
            "a digest mismatch must reject before any VM is ever created/booted"
        );
    }

    /// a fresh VM is refused, before any download, when its reservation does not fit.
    #[tokio::test]
    async fn a_deploy_is_refused_when_its_disk_reservation_does_not_fit() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        vm_executor.settings.vm_disk_limit_bytes = 1 << 62;
        let workload_id = Uuid::new_v4();

        let error = vm_executor
            .deploy(request(workload_id, Uuid::new_v4(), &digest))
            .await
            .expect_err("the reservation cannot fit");
        let ExecutorError::Engine(message) = error else {
            panic!("expected an engine refusal, got {error:?}");
        };
        assert!(message.contains("reservation refused"), "{message}");
        assert!(message.contains("1 VM(s)"), "{message}");
        assert!(engine.created.lock().expect("created lock").is_empty());
        let record = vm_executor
            .state
            .workload(&workload_id.to_string())
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
    }

    /// an image whose declared virtual size is above the limit is refused before a VM exists.
    #[tokio::test]
    async fn an_image_above_the_disk_limit_is_refused_before_any_vm_is_created() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        vm_executor.settings.vm_disk_limit_bytes = 1 << 19;

        let error = vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await
            .expect_err("the virtual size is above the limit");
        let ExecutorError::InvalidRequest(message) = error else {
            panic!("expected an invalid request, got {error:?}");
        };
        assert!(message.contains("above the disk limit"), "{message}");
        assert!(engine.created.lock().expect("created lock").is_empty());
    }

    /// A fetch that fails the way the real one did on a runner: the send fails before any byte.
    struct FailingImageFetcher;

    #[async_trait]
    impl ImageFetcher for FailingImageFetcher {
        async fn fetch_to_file(
            &self,
            _url: &str,
            _dest: &std::path::Path,
        ) -> Result<String, ExecutorError> {
            Err(ExecutorError::Engine(
                "the VM image could not be fetched".to_string(),
            ))
        }
    }

    #[tokio::test]
    async fn a_refused_image_fetch_leaves_no_vm_record_holding_capacity() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        vm_executor.image_fetcher = Arc::new(FailingImageFetcher);

        let error = vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await
            .expect_err("the fetch fails");
        assert!(
            error.to_string().contains("could not be fetched"),
            "{error}"
        );
        // no VM was created, and nothing under the sockets folder names one
        assert!(engine.created.lock().expect("created lock").is_empty());
        let held = vms_holding_capacity(&vm_executor.state, &vm_executor.settings.vm_sockets_dir)
            .expect("holding");
        assert!(held.is_empty(), "a refused fetch holds capacity: {held:?}");
    }

    #[tokio::test]
    async fn deploy_creates_starts_and_confirms_a_vm_and_is_idempotent() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);

        let first = vm_executor
            .deploy(request.clone())
            .await
            .expect("first deploy");
        let second = vm_executor.deploy(request).await.expect("idempotent retry");
        assert_eq!(first, second);
        assert_eq!(engine.created.lock().expect("created lock").len(), 1);
        assert_eq!(engine.started.lock().expect("started lock").len(), 1);
    }

    #[tokio::test]
    async fn deploy_enforces_the_max_vm_workloads_ceiling_independent_of_max_workloads() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 1, cache);

        vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await
            .expect("first VM within quota");
        let second = vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await;
        assert!(
            second.is_err(),
            "a second VM must exceed max_vm_workloads=1"
        );
    }

    #[tokio::test]
    async fn stop_removes_the_vm_and_is_idempotent() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        let handle = vm_executor.deploy(request.clone()).await.expect("deploy");

        vm_executor.stop(&request.workload_id).await.expect("stop");
        assert_eq!(
            engine.removed.lock().expect("removed lock").as_slice(),
            &[handle]
        );
        vm_executor
            .stop(&request.workload_id)
            .await
            .expect("idempotent stop");
        assert_eq!(engine.removed.lock().expect("removed lock").len(), 1);
    }

    #[tokio::test]
    async fn recover_reconciles_a_running_vm_without_recreating_it() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        let handle = {
            let vm_executor = executor(
                engine.clone(),
                directory.path(),
                bytes.clone(),
                4,
                cache.clone(),
            );
            vm_executor.deploy(request.clone()).await.expect("deploy")
        };

        let recovered = executor(engine.clone(), directory.path(), bytes, 4, cache);
        recovered.recover().await.expect("recover");
        assert_eq!(
            recovered.deploy(request).await.expect("idempotent retry"),
            handle
        );
        assert_eq!(engine.created.lock().expect("created lock").len(), 1);
    }

    #[tokio::test]
    async fn a_failed_vm_create_frees_the_slot_and_stop_closes_the_record() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let failing = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        engine
            .fail_create
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(vm_executor.deploy(failing.clone()).await.is_err());
        let wrong_image = request(Uuid::new_v4(), Uuid::new_v4(), &"0".repeat(64));
        assert!(vm_executor.deploy(wrong_image.clone()).await.is_err());
        for request in [&failing, &wrong_image] {
            let record = vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record");
            assert_eq!(record.phase, WorkloadPhase::Failed);
            vm_executor.stop(&request.workload_id).await.expect("stop");
        }

        engine
            .fail_create
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(vm_executor.deploy(failing).await.is_err(), "stopped");
        vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await
            .expect("free slot");
    }

    // two workload ids whose VM keys collide (32 bits of a hash, found by a short search).
    fn colliding_workload_ids() -> (String, String) {
        let mut seen = HashMap::new();
        for i in 0..2_000_000u32 {
            let id = format!("collide-{i}");
            if let Some(earlier) = seen.insert(handle_for_workload(&id), id.clone()) {
                return (earlier, id);
            }
        }
        panic!("no colliding workload ids in the first two million");
    }

    #[tokio::test]
    async fn a_record_without_a_handle_removes_only_the_vm_its_name_holds() {
        let (id_a, id_b) = colliding_workload_ids();
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, _digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let key = handle_for_workload(&id_a);
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        // The name recorded for the key is A's.
        std::fs::write(
            cloud_hypervisor::name_file(&root, &key),
            format!("openinfra-{id_a}"),
        )
        .expect("name record");

        // B has no handle of its own: its removal leaves A's VM alone.
        vm_executor
            .remove_unrecorded(&id_b)
            .await
            .expect("B's removal");
        assert!(engine.removed.lock().expect("removed").is_empty());

        // A's own removal goes through.
        vm_executor
            .remove_unrecorded(&id_a)
            .await
            .expect("A's removal");
        assert_eq!(*engine.removed.lock().expect("removed"), vec![key]);
    }

    // one orphan VM that cannot be removed does not stop recovery of the others. The failing one
    // is Stopping, so a later pass tries again; the other is removed and closed.
    #[tokio::test]
    async fn recover_goes_on_past_an_orphan_vm_that_cannot_be_removed() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            4,
            cache.path().to_path_buf(),
        );
        let root = vm_executor.settings.vm_sockets_dir.clone();
        let mut orphans = Vec::new();
        for _ in 0..2 {
            let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
            vm_executor.deploy(request.clone()).await.expect("deploy");
            let key = handle_for_workload(&request.workload_id);
            let mut record = vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record");
            record.vm_handle = None;
            record.phase = WorkloadPhase::Starting;
            vm_executor.state.store_workload(&record).expect("store");
            std::fs::write(
                cloud_hypervisor::name_file(&root, &key),
                format!("openinfra-{}", request.workload_id),
            )
            .expect("name record");
            orphans.push((request.workload_id, key));
        }
        engine.removed.lock().expect("removed").clear();
        let (stuck_id, stuck_key) = orphans[0].clone();
        let (cleared_id, cleared_key) = orphans[1].clone();
        engine
            .remove_failures
            .lock()
            .expect("remove failures")
            .insert(stuck_key, "a process does not die".to_string());

        vm_executor.recover().await.expect("recover goes on");

        assert_eq!(
            vm_executor.state.workload(&stuck_id).expect("record").phase,
            WorkloadPhase::Stopping
        );
        assert_eq!(
            vm_executor
                .state
                .workload(&cleared_id)
                .expect("record")
                .phase,
            WorkloadPhase::Failed
        );
        assert_eq!(*engine.removed.lock().expect("removed"), vec![cleared_key]);
    }

    // a name file that cannot be read is an error, not "nothing here": the VM may still run.
    #[tokio::test]
    async fn an_unreadable_name_file_is_an_error_and_removes_nothing() {
        let (id_a, _) = colliding_workload_ids();
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, _digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let key = handle_for_workload(&id_a);
        let root = vm_executor.settings.vm_sockets_dir.clone();
        // A directory where the name file should be: reading it fails with something other than NotFound.
        std::fs::create_dir_all(cloud_hypervisor::name_file(&root, &key)).expect("unreadable name");

        assert!(vm_executor.remove_unrecorded(&id_a).await.is_err());
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    // the one check for a recorded handle. A name file that holds another workload's name means
    // the key is another VM's, so a recorded handle of this workload removes nothing there.
    #[tokio::test]
    async fn a_recorded_handle_is_not_removed_when_its_key_holds_another_name() {
        let (id_a, id_b) = colliding_workload_ids();
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, _digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let key = handle_for_workload(&id_a);
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        std::fs::write(
            cloud_hypervisor::name_file(&root, &key),
            format!("openinfra-{id_a}"),
        )
        .expect("name record");

        vm_executor
            .remove_recorded(&id_b, &key)
            .await
            .expect("B's recorded handle");
        assert!(engine.removed.lock().expect("removed").is_empty());

        vm_executor
            .remove_recorded(&id_a, &key)
            .await
            .expect("A's recorded handle");
        assert_eq!(*engine.removed.lock().expect("removed"), vec![key]);
    }

    // a stop whose recorded key now holds another workload's VM shuts nothing down, and removes
    // nothing. Before the fix the shutdown ran first, through the stale handle.
    #[tokio::test]
    async fn stop_does_not_shut_down_a_vm_its_recorded_key_no_longer_holds() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            4,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        // The record's key is now a key that holds another workload's name.
        let stale_key = handle_for_workload(&Uuid::new_v4().to_string());
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        std::fs::write(
            cloud_hypervisor::name_file(&root, &stale_key),
            "openinfra-someone-else",
        )
        .expect("name record");
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        // The engine knows that VM as running, so a shutdown through the stale key would be recorded.
        engine
            .observations
            .lock()
            .expect("observations lock")
            .insert(
                stale_key.clone(),
                VmObservation {
                    running: true,
                    status: "running".to_string(),
                },
            );
        record.vm_handle = Some(stale_key);
        vm_executor.state.store_workload(&record).expect("store");
        engine.stopped.lock().expect("stopped").clear();
        engine.removed.lock().expect("removed").clear();

        vm_executor.stop(&request.workload_id).await.expect("stop");

        assert!(engine.stopped.lock().expect("stopped").is_empty());
        assert!(engine.removed.lock().expect("removed").is_empty());
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Stopped
        );
    }

    // A recorded handle that is not a VM key is damaged: stop is an error and no VM is touched.
    #[tokio::test]
    async fn stop_refuses_a_damaged_recorded_key_and_touches_no_vm() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            4,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.vm_handle = Some("/etc/damaged".to_string());
        vm_executor.state.store_workload(&record).expect("store");
        engine.stopped.lock().expect("stopped").clear();
        engine.removed.lock().expect("removed").clear();

        assert!(vm_executor.stop(&request.workload_id).await.is_err());
        assert!(engine.stopped.lock().expect("stopped").is_empty());
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    // a repeated deploy of a record whose key holds another workload's name, in each phase, never
    // acts on the other's VM. Each test fails without the fix.
    async fn stale_key_record(
        phase: WorkloadPhase,
        other_running: bool,
    ) -> (
        tempfile::TempDir,
        tempfile::TempDir,
        Arc<FakeVmEngine>,
        VmExecutor,
        String,
        VmDeployRequest,
    ) {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            4,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let stale_key = handle_for_workload(&Uuid::new_v4().to_string());
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        std::fs::write(
            cloud_hypervisor::name_file(&root, &stale_key),
            "openinfra-someone-else",
        )
        .expect("name record");
        engine
            .observations
            .lock()
            .expect("observations lock")
            .insert(
                stale_key.clone(),
                VmObservation {
                    running: other_running,
                    status: if other_running { "running" } else { "shutdown" }.to_string(),
                },
            );
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.vm_handle = Some(stale_key.clone());
        record.phase = phase;
        vm_executor.state.store_workload(&record).expect("store");
        engine.started.lock().expect("started").clear();
        engine.rate_limit_calls.lock().expect("rate").clear();
        (directory, cache, engine, vm_executor, stale_key, request)
    }

    #[tokio::test]
    async fn a_repeated_deploy_of_a_running_record_leaves_the_other_vm_alone() {
        let (_d, _c, engine, vm_executor, stale_key, request) =
            stale_key_record(WorkloadPhase::Running, true).await;
        let answer = vm_executor.deploy(request.clone()).await;
        assert!(answer.as_deref().map_or(true, |handle| handle != stale_key));
        assert!(engine
            .rate_limit_calls
            .lock()
            .expect("rate")
            .iter()
            .all(|(handle, _)| *handle != stale_key));
    }

    #[tokio::test]
    async fn a_repeated_deploy_of_a_stopped_record_does_not_resume_the_other_vm() {
        let (_d, _c, engine, vm_executor, stale_key, request) =
            stale_key_record(WorkloadPhase::Stopped, true).await;
        assert!(vm_executor.deploy(request.clone()).await.is_err());
        assert!(engine.rate_limit_calls.lock().expect("rate").is_empty());
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Stopped
        );
        assert!(!engine.started.lock().expect("started").contains(&stale_key));
    }

    #[tokio::test]
    async fn a_repeated_deploy_of_a_failed_record_does_not_start_the_other_vm() {
        let (_d, _c, engine, vm_executor, stale_key, request) =
            stale_key_record(WorkloadPhase::Failed, false).await;
        let _ = vm_executor.deploy(request.clone()).await;
        assert!(!engine.started.lock().expect("started").contains(&stale_key));
    }

    #[tokio::test]
    async fn get_status_answers_no_vm_for_a_handle_another_name_holds() {
        let (_d, _c, _engine, vm_executor, _stale_key, request) =
            stale_key_record(WorkloadPhase::Running, true).await;
        let status = vm_executor
            .get_status(&request.workload_id)
            .await
            .expect("status");
        assert_eq!(status.state, State::Deploying as i32);
        assert_eq!(status.details, "no VM yet");
    }

    // after a handle is dropped, the next deploy's VM gets its own bandwidth limit. Without the
    // fix, rate_limited stays true from the dropped VM, so the new VM is never limited.
    #[tokio::test]
    async fn a_redeploy_after_a_dropped_handle_applies_the_limit_to_the_new_vm() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            4,
            cache.path().to_path_buf(),
        );
        let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        request.egress_mbps = 5;
        vm_executor.deploy(request.clone()).await.expect("deploy");
        assert!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .rate_limited
        );

        // The record's key now holds another workload's name, and the workload failed.
        let stale_key = handle_for_workload(&Uuid::new_v4().to_string());
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        std::fs::write(
            cloud_hypervisor::name_file(&root, &stale_key),
            "openinfra-someone-else",
        )
        .expect("name record");
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.vm_handle = Some(stale_key);
        record.phase = WorkloadPhase::Failed;
        vm_executor.state.store_workload(&record).expect("store");
        engine.rate_limit_calls.lock().expect("rate").clear();

        let new_handle = vm_executor.deploy(request.clone()).await.expect("redeploy");
        let calls = engine.rate_limit_calls.lock().expect("rate").clone();
        assert_eq!(calls, vec![(new_handle, 5)]);
    }

    // a stop an Agent restart interrupted, with the VM already shut down, is finished by the
    // lease pass: one remove, and the record ends Stopped. Without the fix recover closed it early.
    #[tokio::test]
    async fn a_restart_during_a_stop_of_a_shut_down_vm_is_finished_by_the_lease_pass() {
        let (_d, _c, engine, vm_executor, handle, request) = running_vm().await;
        engine.observations.lock().expect("observations").insert(
            handle.clone(),
            VmObservation {
                running: false,
                status: "shutdown".to_string(),
            },
        );
        set_phase(&vm_executor, &request.workload_id, WorkloadPhase::Stopping);
        engine.removed.lock().expect("removed").clear();

        vm_executor.recover().await.expect("recover");
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Stopping
        );
        assert!(engine.removed.lock().expect("removed").is_empty());

        vm_executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Stopped
        );
        assert_eq!(*engine.removed.lock().expect("removed"), vec![handle]);
    }

    // the same stop with the VM still running: recover leaves it Stopping, and the lease pass
    // shuts it down and removes it once.
    #[tokio::test]
    async fn a_restart_during_a_stop_of_a_running_vm_is_finished_by_the_lease_pass() {
        let (_d, _c, engine, vm_executor, handle, request) = running_vm().await;
        set_phase(&vm_executor, &request.workload_id, WorkloadPhase::Stopping);
        engine.removed.lock().expect("removed").clear();

        vm_executor.recover().await.expect("recover");
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Stopping
        );

        vm_executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Stopped
        );
        assert_eq!(*engine.removed.lock().expect("removed"), vec![handle]);
    }

    // a recovered running VM gets its limit set again, even when the flag says it has one.
    #[tokio::test]
    async fn recover_sets_the_limit_of_a_running_vm_again_whatever_the_flag_says() {
        let (_d, _c, engine, vm_executor, handle, request) = running_vm().await;
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.rate_limited = true;
        vm_executor.state.store_workload(&record).expect("store");
        engine.rate_limit_calls.lock().expect("rate").clear();

        vm_executor.recover().await.expect("recover");
        assert_eq!(
            *engine.rate_limit_calls.lock().expect("rate"),
            vec![(handle, 5)]
        );
    }

    async fn running_vm() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        Arc<FakeVmEngine>,
        VmExecutor,
        String,
        VmDeployRequest,
    ) {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            4,
            cache.path().to_path_buf(),
        );
        let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        request.egress_mbps = 5;
        let handle = vm_executor.deploy(request.clone()).await.expect("deploy");
        engine.rate_limit_calls.lock().expect("rate").clear();
        engine.removed.lock().expect("removed").clear();
        (directory, cache, engine, vm_executor, handle, request)
    }

    fn set_phase(vm_executor: &VmExecutor, workload_id: &str, phase: WorkloadPhase) {
        let mut record = vm_executor.state.workload(workload_id).expect("record");
        record.phase = phase;
        vm_executor.state.store_workload(&record).expect("store");
    }

    fn phase_of(vm_executor: &VmExecutor, workload_id: &str) -> WorkloadPhase {
        vm_executor
            .state
            .workload(workload_id)
            .expect("record")
            .phase
    }

    // A failed record whose VM cannot be inspected stays Failed, as it does for containers.
    #[tokio::test]
    async fn recover_keeps_a_failed_record_failed_when_its_vm_cannot_be_inspected() {
        let (_d, _c, _engine, vm_executor, handle, request) = running_vm().await;
        let _ = handle;
        set_phase(&vm_executor, &request.workload_id, WorkloadPhase::Failed);
        // The engine has no observation for the record's handle now, so inspect fails.
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.vm_handle = Some(handle_for_workload("no-such-workload"));
        vm_executor.state.store_workload(&record).expect("store");

        vm_executor.recover().await.expect("recover");
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Failed
        );
    }

    // a name record that cannot be read during recover, and readable again before the lease
    // pass, does not get the VM stopped and removed. Without the fix the recover set Stopping, and
    // the pass stopped the VM and removed its disk.
    #[tokio::test]
    async fn an_unreadable_name_at_recovery_does_not_stop_and_remove_a_running_vm() {
        let (_d, _c, engine, vm_executor, handle, request) = running_vm().await;
        let root = vm_executor.settings.vm_sockets_dir.clone();
        let name_path = cloud_hypervisor::name_file(&root, &handle);
        let _ = std::fs::remove_file(&name_path);
        std::fs::create_dir_all(&name_path).expect("unreadable name");

        vm_executor.recover().await.expect("recover");
        std::fs::remove_dir_all(&name_path).expect("name back");
        std::fs::write(&name_path, format!("openinfra-{}", request.workload_id)).expect("name");

        vm_executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        assert!(engine.removed.lock().expect("removed").is_empty());
        assert_ne!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Stopped
        );
    }

    // a repeated deploy of a record being stopped is refused, and no VM is started or kept.
    #[tokio::test]
    async fn a_repeated_deploy_of_a_stopping_record_is_refused() {
        let (_d, _c, engine, vm_executor, _handle, request) = running_vm().await;
        set_phase(&vm_executor, &request.workload_id, WorkloadPhase::Stopping);
        engine.started.lock().expect("started").clear();
        assert!(vm_executor.deploy(request.clone()).await.is_err());
        assert!(engine.started.lock().expect("started").is_empty());
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Stopping
        );
    }

    // a kept VM that was already shut down (stop_keeping_data) is removed by remove_kept, even
    // though a second shutdown answers an error. Without the fix the removal never ran.
    #[tokio::test]
    async fn remove_kept_removes_a_vm_that_a_second_shutdown_refuses() {
        let (_d, _c, engine, vm_executor, handle, request) = running_vm().await;
        vm_executor
            .stop_keeping_data(&request.workload_id, 0)
            .await
            .expect("kept");
        engine.removed.lock().expect("removed").clear();

        vm_executor
            .remove_kept(&request.workload_id)
            .await
            .expect("remove_kept");
        assert_eq!(*engine.removed.lock().expect("removed"), vec![handle]);
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Stopped
        );
    }

    /// A VM that ran, was shut down with its disk kept, and is deployed again while starts fail.
    async fn redeployed_with_a_failing_start(
        runs_although_it_failed: bool,
        fail_stop: bool,
        fail_kill: bool,
    ) -> (
        tempfile::TempDir,
        tempfile::TempDir,
        Arc<FakeVmEngine>,
        VmExecutor,
        String,
        VmDeployRequest,
    ) {
        use std::sync::atomic::Ordering::SeqCst;
        let (directory, cache, engine, vm_executor, handle, request) = running_vm().await;
        vm_executor
            .stop_keeping_volumes(&request.workload_id)
            .await
            .expect("shut down, disk kept");
        engine.fail_start.store(true, SeqCst);
        engine
            .runs_after_a_failed_start
            .store(runs_although_it_failed, SeqCst);
        engine.fail_stop.store(fail_stop, SeqCst);
        engine.fail_kill.store(fail_kill, SeqCst);
        assert!(vm_executor.deploy(request.clone()).await.is_err());
        (directory, cache, engine, vm_executor, handle, request)
    }

    #[tokio::test]
    async fn a_repeated_deploy_whose_start_fails_keeps_the_disk_and_can_start_later() {
        let (_d, _c, engine, vm_executor, handle, request) =
            redeployed_with_a_failing_start(false, false, false).await;
        assert!(engine.removed.lock().expect("removed").is_empty());
        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.vm_handle.as_deref(), Some(handle.as_str()));
        assert_eq!(record.phase, WorkloadPhase::Failed);

        engine
            .fail_start
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            vm_executor.deploy(request.clone()).await.expect("deploy"),
            handle,
            "the same VM, with its disk"
        );
        assert_eq!(engine.created.lock().expect("created").len(), 1);
    }

    #[tokio::test]
    async fn a_kept_vm_that_runs_after_a_failed_start_is_put_down_with_its_disk_kept() {
        let (_d, _c, engine, vm_executor, handle, request) =
            redeployed_with_a_failing_start(true, false, false).await;
        assert!(!engine.inspect(&handle).await.expect("inspect").running);
        assert!(engine.removed.lock().expect("removed").is_empty());
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Failed
        );

        let (_d, _c, engine, vm_executor, handle, request) =
            redeployed_with_a_failing_start(true, true, false).await;
        assert_eq!(*engine.killed.lock().expect("killed"), vec![handle]);
        assert!(engine.removed.lock().expect("removed").is_empty());
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Failed
        );

        // It may still run, so it is not recorded as down.
        let (_d, _c, engine, vm_executor, _handle, request) =
            redeployed_with_a_failing_start(true, true, true).await;
        assert!(engine.removed.lock().expect("removed").is_empty());
        assert_eq!(
            phase_of(&vm_executor, &request.workload_id),
            WorkloadPhase::Lost
        );
    }

    #[tokio::test]
    async fn a_first_deploy_whose_start_fails_still_removes_its_new_vm() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        engine
            .fail_start
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        assert!(vm_executor.deploy(request.clone()).await.is_err());
        assert_eq!(engine.removed.lock().expect("removed").len(), 1);
        assert!(vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record")
            .vm_handle
            .is_none());
    }

    // An Agent killed between spawn and record leaves a VMM with no handle. recover() removes it by
    // the name its key holds, so the VMM does not run past its lease, and closes the record.
    // A VM whose data stays, whose shutdown fails: its VMM is killed, and nothing it left (folder,
    // slot, tap) is removed. The error is not returned while the VMM still runs.
    /// Deploys a VM, then drops its handle from the record, as a record without one (an Agent killed
    /// between spawn and record). Returns the handle the VM had, and the key it is named by.
    async fn deployed_without_handle(
        engine: Arc<FakeVmEngine>,
        directory: &std::path::Path,
        cache: &std::path::Path,
    ) -> (VmExecutor, String, String, String) {
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(engine.clone(), directory, bytes, 1, cache.to_path_buf());
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        let handle = record.vm_handle.take().expect("handle");
        vm_executor
            .state
            .store_workload(&record)
            .expect("store the record without its handle");
        let key = handle_for_workload(&request.workload_id);
        // The real engine names a VM by its key, which is its handle; the test double numbers its VMs.
        // Its observation is moved to the key, so the stop finds the VM as the real engine would.
        {
            let mut observations = engine.observations.lock().expect("observations lock");
            let seen = observations.remove(&handle).expect("the deployed VM");
            observations.insert(key.clone(), seen);
        }
        // The real engine names the VM at create; the test double does not, so the name is written
        // here as the real one holds it.
        let names = &vm_executor.settings.vm_sockets_dir;
        std::fs::create_dir_all(names).expect("sockets dir");
        std::fs::write(
            cloud_hypervisor::name_file(names, &key),
            format!("openinfra-{}", request.workload_id),
        )
        .expect("name file");
        (vm_executor, request.workload_id, handle, key)
    }

    #[tokio::test]
    async fn a_keep_stop_without_a_handle_fails_while_the_vm_cannot_be_seen_down() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (vm_executor, workload_id, _handle, key) =
            deployed_without_handle(engine.clone(), directory.path(), cache.path()).await;
        engine.removed.lock().expect("removed").clear();
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(vm_executor
            .stop_keeping_volumes(&workload_id)
            .await
            .is_err());

        let record = vm_executor.state.workload(&workload_id).expect("record");
        assert_ne!(
            record.phase,
            WorkloadPhase::Failed,
            "an unproven stop must not be recorded"
        );
        assert!(
            engine.removed.lock().expect("removed").is_empty(),
            "nothing is deleted on a guess"
        );
        assert!(engine.killed.lock().expect("killed").is_empty());
        assert!(cloud_hypervisor::name_file(&vm_executor.settings.vm_sockets_dir, &key).exists());
    }

    #[tokio::test]
    async fn a_resent_keep_stop_succeeds_once_the_vm_is_seen_down() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (vm_executor, workload_id, _handle, key) =
            deployed_without_handle(engine.clone(), directory.path(), cache.path()).await;
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(vm_executor
            .stop_keeping_volumes(&workload_id)
            .await
            .is_err());

        engine
            .fail_stop
            .store(false, std::sync::atomic::Ordering::SeqCst);
        vm_executor
            .stop_keeping_volumes(&workload_id)
            .await
            .expect("the resent stop shuts the VM down and succeeds");

        let record = vm_executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert!(!engine.inspect(&key).await.expect("inspect").running);
        assert!(engine.removed.lock().expect("removed").is_empty());
        assert!(engine.killed.lock().expect("killed").is_empty());
    }

    #[tokio::test]
    async fn a_keep_stop_without_a_handle_succeeds_when_nothing_runs_under_its_key() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (vm_executor, workload_id, _handle, key) =
            deployed_without_handle(engine.clone(), directory.path(), cache.path()).await;
        engine.stop(&key).await.expect("the VM is down");
        engine.stopped.lock().expect("stopped").clear();

        vm_executor
            .stop_keeping_volumes(&workload_id)
            .await
            .expect("a VM seen down is a stopped VM");

        assert_eq!(
            vm_executor
                .state
                .workload(&workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Failed
        );
        assert!(
            engine.stopped.lock().expect("stopped").is_empty(),
            "nothing is shut down twice"
        );
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    #[tokio::test]
    async fn a_keep_stop_without_a_handle_succeeds_for_a_vm_that_is_really_gone() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (vm_executor, workload_id, _handle, key) =
            deployed_without_handle(engine.clone(), directory.path(), cache.path()).await;
        std::fs::remove_file(cloud_hypervisor::name_file(
            &vm_executor.settings.vm_sockets_dir,
            &key,
        ))
        .expect("the VM's name is gone");
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);

        vm_executor
            .stop_keeping_volumes(&workload_id)
            .await
            .expect("a VM with no name is not running under this workload");
        vm_executor
            .stop_keeping_volumes(&workload_id)
            .await
            .expect("and a repeat stop of it is not a failure either");
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    #[tokio::test]
    async fn a_keep_data_stop_without_a_handle_fails_while_the_vm_cannot_be_seen_down() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (vm_executor, workload_id, _handle, _key) =
            deployed_without_handle(engine.clone(), directory.path(), cache.path()).await;
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(vm_executor
            .stop_keeping_data(&workload_id, 0)
            .await
            .is_err());
        assert_ne!(
            vm_executor
                .state
                .workload(&workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Failed
        );
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    #[tokio::test]
    async fn stop_keeping_data_kills_a_vmm_that_does_not_answer_and_keeps_its_data() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let handle = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record")
            .vm_handle
            .expect("handle");
        engine.removed.lock().expect("removed").clear();
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let stops = vm_executor
            .stop_keeping_data(&request.workload_id, 0)
            .await
            .expect("the kept stop does not fail while the VMM is killed");

        assert!(stops);
        assert_eq!(*engine.killed.lock().expect("killed"), vec![handle]);
        assert!(engine.removed.lock().expect("removed").is_empty());
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Failed
        );
    }

    #[tokio::test]
    async fn recover_frees_the_slot_of_a_vm_that_was_never_named() {
        // a slot with no name and no folder is freed at restart; a slot whose name is
        // there, or whose folder is, is left alone.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, _digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        let orphan = "oinfra00000aaa";
        let named = "oinfra00000bbb";
        let with_folder = "oinfra00000ccc";
        std::fs::write(network::slot_file(&root, orphan), "0").expect("orphan slot");
        std::fs::write(network::slot_file(&root, named), "1").expect("named slot");
        std::fs::write(cloud_hypervisor::name_file(&root, named), "openinfra-x").expect("name");
        std::fs::write(network::slot_file(&root, with_folder), "2").expect("folder slot");
        std::fs::create_dir_all(root.join(with_folder)).expect("folder");

        vm_executor.recover().await.expect("recover");

        assert!(!network::slot_file(&root, orphan).exists());
        assert!(network::slot_file(&root, named).exists());
        assert!(network::slot_file(&root, with_folder).exists());
    }

    #[tokio::test]
    async fn recover_stops_a_workload_that_was_retired_whatever_its_phase() {
        // a retired workload's lease is closed, so a VM the Agent finds running after a cut
        // is stopped, not taken back as Running.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        vm_executor
            .state
            .retire_workload(&request.workload_id)
            .expect("retire");

        vm_executor.recover().await.expect("recover");

        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Stopping);
    }

    #[tokio::test]
    async fn a_given_up_vm_that_still_runs_is_stopped_at_restart_and_keeps_its_disk() {
        // rows 6 and 8 of the restart table: a given-up VM whose VMM runs is shut down, its
        // record is Failed, and nothing is removed.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        let handle = vm_executor.deploy(request.clone()).await.expect("deploy");
        vm_executor
            .state
            .give_up_workload(&request.workload_id)
            .expect("give up");
        engine.stopped.lock().expect("stopped").clear();
        engine.removed.lock().expect("removed").clear();

        vm_executor.recover().await.expect("recover");

        assert_eq!(*engine.stopped.lock().expect("stopped"), vec![handle]);
        assert!(engine.removed.lock().expect("removed").is_empty());
        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
    }

    #[tokio::test]
    async fn a_given_up_vm_that_cannot_be_stopped_does_not_stop_the_restart() {
        // a given-up VM whose VMM cannot be stopped or killed is kept as Lost, and the restart
        // goes on with the other workloads; the lease end removes it later.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            2,
            cache.path().to_path_buf(),
        );
        let stuck = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(stuck.clone()).await.expect("deploy");
        vm_executor
            .state
            .give_up_workload(&stuck.workload_id)
            .expect("give up");
        let other = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor
            .deploy(other.clone())
            .await
            .expect("deploy other");
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        engine
            .fail_kill
            .store(true, std::sync::atomic::Ordering::SeqCst);

        vm_executor.recover().await.expect("the restart goes on");

        let record = vm_executor
            .state
            .workload(&stuck.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Lost);
        let other_record = vm_executor
            .state
            .workload(&other.workload_id)
            .expect("other record");
        assert_eq!(other_record.phase, WorkloadPhase::Running);
    }

    #[tokio::test]
    async fn a_given_up_workload_without_a_handle_has_its_orphan_removed() {
        // an Agent killed between the spawn and the record, after the workload was given up.
        // The orphan is removed by its name, as for a workload that was not given up.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let key = handle_for_workload(&request.workload_id);
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.vm_handle = None;
        record.phase = WorkloadPhase::Starting;
        vm_executor.state.store_workload(&record).expect("store");
        vm_executor
            .state
            .give_up_workload(&request.workload_id)
            .expect("give up");
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        std::fs::write(
            cloud_hypervisor::name_file(&root, &key),
            format!("openinfra-{}", request.workload_id),
        )
        .expect("name record");
        engine.removed.lock().expect("removed").clear();

        vm_executor.recover().await.expect("recover");

        assert_eq!(*engine.removed.lock().expect("removed"), vec![key]);
    }

    #[tokio::test]
    async fn a_retired_vm_that_is_gone_is_stopping_at_restart() {
        // Row 5 of the restart table: a retired workload whose VMM is gone is Stopping, so the lease
        // pass finishes its stop.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        let handle = vm_executor.deploy(request.clone()).await.expect("deploy");
        vm_executor
            .state
            .retire_workload(&request.workload_id)
            .expect("retire");
        engine
            .observations
            .lock()
            .expect("observations")
            .remove(&handle);

        vm_executor.recover().await.expect("recover");

        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Stopping);
    }

    #[tokio::test]
    async fn a_failed_vm_record_counts_for_room_until_it_is_stopped() {
        // row 9: a Failed VM record that keeps its disk or its VMM holds room; Stopped does not.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.phase = WorkloadPhase::Failed;
        vm_executor.state.store_workload(&record).expect("store");
        assert_eq!(
            vms_holding_capacity(&vm_executor.state, &vm_executor.settings.vm_sockets_dir)
                .expect("room"),
            vec![request.workload_id.clone()]
        );
        record.phase = WorkloadPhase::Stopped;
        vm_executor.state.store_workload(&record).expect("store");
        assert!(
            vms_holding_capacity(&vm_executor.state, &vm_executor.settings.vm_sockets_dir)
                .expect("room")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_stop_only_executor_takes_no_new_vm() {
        // with the VM option off but VMs left, the executor refuses every new VM.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let mut vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        vm_executor.accepts_new = false;
        let refused = vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await;
        assert!(
            matches!(refused, Err(ExecutorError::VmDisabled)),
            "{refused:?}"
        );
        assert!(engine.created.lock().expect("created").is_empty());
    }

    #[tokio::test]
    async fn a_given_up_workload_keeps_its_disk_across_a_restart() {
        // give up with the disk kept, restart, and a lease pass: the record stays Failed and
        // is not taken to Stopping, so its disk is not removed.
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        vm_executor
            .state
            .give_up_workload(&request.workload_id)
            .expect("give up");
        vm_executor
            .stop_keeping_volumes(&request.workload_id)
            .await
            .expect("stop, keeping the disk");

        vm_executor.recover().await.expect("recover");
        vm_executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("lease pass");

        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("the record is kept");
        assert_eq!(record.phase, WorkloadPhase::Failed);
    }

    #[test]
    fn a_running_vm_keeps_the_settings_it_started_with() {
        // the uid range, subnet and sockets folder of a VM that is not stopped are not changed
        // under it. The Agent goes on with the recorded settings.
        let directory = tempfile::tempdir().expect("directory");
        let state = LocalState::open(directory.path()).expect("state");
        let settings = |range: &str| ExecutorSettings {
            vm_id_range: Some(range.to_string()),
            vm_subnet: Some("10.200.0.0/24".to_string()),
            vm_sockets_dir: directory.path().join("sockets"),
            ..ExecutorSettings::default()
        };
        let first =
            effective_vm_settings(&state, &settings("1500000000-1500000063")).expect("first");
        assert_eq!(first.vm_id_range.as_deref(), Some("1500000000-1500000063"));
        // With no VM holding capacity, the new settings are taken and recorded.
        let moved =
            effective_vm_settings(&state, &settings("1600000000-1600000063")).expect("no VM");
        assert_eq!(moved.vm_id_range.as_deref(), Some("1600000000-1600000063"));
        let mut record = WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: "vm-holding".to_string(),
            lease_id: "lease".to_string(),
            image: "https://example.com/image.qcow2".to_string(),
            spec_hash: [3; 32],
            container_id: None,
            vm_handle: Some("oinfra00000001".to_string()),
            runtime: WorkloadRuntime::Vm,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        state.reserve_workload(&record, 4).expect("reserve the VM");
        let kept = effective_vm_settings(&state, &settings("1500000000-1500000063")).expect("kept");
        assert_eq!(kept.vm_id_range.as_deref(), Some("1600000000-1600000063"));
        // Stopped, the new settings are taken again.
        record.phase = WorkloadPhase::Stopped;
        state.store_workload(&record).expect("stop the VM");
        let taken =
            effective_vm_settings(&state, &settings("1500000000-1500000063")).expect("taken");
        assert_eq!(taken.vm_id_range.as_deref(), Some("1500000000-1500000063"));
    }

    #[tokio::test]
    async fn recover_removes_an_orphan_vmm_by_its_name() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let key = handle_for_workload(&request.workload_id);
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.vm_handle = None;
        record.phase = WorkloadPhase::Starting;
        vm_executor.state.store_workload(&record).expect("store");
        let root = vm_executor.settings.vm_sockets_dir.clone();
        std::fs::create_dir_all(&root).expect("sockets root");
        std::fs::write(
            cloud_hypervisor::name_file(&root, &key),
            format!("openinfra-{}", request.workload_id),
        )
        .expect("name record");
        engine.removed.lock().expect("removed").clear();

        vm_executor.recover().await.expect("recover");

        assert_eq!(*engine.removed.lock().expect("removed"), vec![key]);
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Failed
        );
    }

    #[tokio::test]
    async fn vm_expiry_covers_stopping_and_lost_records() {
        let directory = tempfile::tempdir().expect("directory");
        let cache = tempfile::tempdir().expect("cache");
        let engine = Arc::new(FakeVmEngine::default());
        let (bytes, digest) = image_fixture();
        let vm_executor = executor(
            engine.clone(),
            directory.path(),
            bytes,
            1,
            cache.path().to_path_buf(),
        );
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        let handle = vm_executor.deploy(request.clone()).await.expect("deploy");
        let now = UNIX_EPOCH + std::time::Duration::from_secs(4_102_445_000);
        let phase = || {
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase
        };

        // a VMM that refuses the shutdown is removed all the same, so the stop completes in
        // this pass rather than waiting in Stopping for a shutdown that never comes.
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            vm_executor.enforce_lease_expiry(now).await.expect("expiry"),
            vec![request.workload_id.clone()]
        );
        assert_eq!(phase(), WorkloadPhase::Stopped);

        // A record the lease expiry finds Lost is removed the same way.
        let mut record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.phase = WorkloadPhase::Lost;
        vm_executor.state.store_workload(&record).expect("store");
        engine
            .observations
            .lock()
            .expect("observations")
            .remove(&handle);
        engine
            .fail_stop
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            vm_executor.enforce_lease_expiry(now).await.expect("expiry"),
            vec![request.workload_id.clone()]
        );
        assert_eq!(phase(), WorkloadPhase::Stopped);
    }

    /// Three deploys that failed before any VM existed hold nothing after their term.
    #[tokio::test]
    async fn failed_deploys_without_a_vm_hold_nothing_after_their_term() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let sockets = vm_executor.settings.vm_sockets_dir.clone();
        let state = &vm_executor.state;
        for _ in 0..3 {
            let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
            request.lease_end = 1_700_000_000;
            // A wrong image hash fails the deploy before any VM exists.
            request.vm_image_sha256 = "0".repeat(64);
            assert!(vm_executor.deploy(request.clone()).await.is_err());
            let mut record = state.workload(&request.workload_id).expect("record");
            record.phase = WorkloadPhase::Failed;
            record.vm_handle = None;
            state.store_workload(&record).expect("store");
        }
        // No VMM was ever named for them, so they hold no room or disk, term or not.
        assert!(vms_holding_capacity(state, &sockets)
            .expect("room")
            .is_empty());

        vm_executor
            .enforce_lease_expiry(UNIX_EPOCH + std::time::Duration::from_secs(1_700_001_000))
            .await
            .expect("enforce lease expiry");

        assert!(vms_holding_capacity(state, &sockets)
            .expect("room")
            .is_empty());
        assert!(state
            .workloads()
            .expect("records")
            .iter()
            .filter(|record| record.runtime == WorkloadRuntime::Vm)
            .all(|record| record.phase == WorkloadPhase::Stopped));
    }

    /// A Failed VM whose name file sits in the folder it was created in still holds, even when
    /// the configuration now names another folder.
    #[tokio::test]
    async fn a_failed_vm_in_the_recorded_folder_still_holds_when_the_folder_changes() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let recorded = vm_executor.settings.vm_sockets_dir.clone();
        // The settings the VMs run under are recorded when the backend starts.
        effective_vm_settings(&vm_executor.state, &vm_executor.settings).expect("record settings");
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let state = &vm_executor.state;
        let mut record = state.workload(&request.workload_id).expect("record");
        record.phase = WorkloadPhase::Failed;
        record.vm_handle = None;
        state.store_workload(&record).expect("store");
        let key = handle_for_workload(&request.workload_id);
        std::fs::write(
            cloud_hypervisor::name_file(&recorded, &key),
            format!("openinfra-{}", request.workload_id),
        )
        .expect("name file");

        let elsewhere = directory.path().join("another-folder");
        assert_eq!(
            vms_holding_capacity(state, &elsewhere).expect("room"),
            vec![request.workload_id.clone()]
        );
    }

    /// With three failed deploys that never had a VM, a good VM is still admitted,
    /// because the failed ones hold nothing.
    #[tokio::test]
    async fn a_good_vm_is_admitted_after_failed_deploys_that_held_nothing() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        for _ in 0..3 {
            let mut bad = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
            bad.vm_image_sha256 = "0".repeat(64);
            assert!(vm_executor.deploy(bad).await.is_err());
        }
        let good = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor
            .deploy(good)
            .await
            .expect("a good VM is admitted");
    }

    /// Canned nft answers, one call after another (listing the table, then the tables).
    struct NftAnswers(std::sync::Mutex<Vec<std::io::Result<std::process::Output>>>);

    impl crate::rate_limit::CommandRunner for NftAnswers {
        fn run(&self, _program: &str, _args: &[String]) -> std::io::Result<std::process::Output> {
            use std::os::unix::process::ExitStatusExt;
            let mut answers = self.0.lock().expect("answers");
            if answers.is_empty() {
                return Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: b"table ip nat {\n}\n".to_vec(),
                    stderr: Vec::new(),
                });
            }
            answers.remove(0)
        }
    }

    fn nft_output(code: i32) -> std::io::Result<std::process::Output> {
        use std::os::unix::process::ExitStatusExt;
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    fn shared_listing() -> std::io::Result<std::process::Output> {
        use std::os::unix::process::ExitStatusExt;
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: b"table inet openinfra_isolation {\n  chain forward {\n  }\n  chain input {\n  }\n}\n"
                .to_vec(),
            stderr: Vec::new(),
        })
    }

    fn table_listing_with_rule() -> std::io::Result<std::process::Output> {
        use std::os::unix::process::ExitStatusExt;
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: b"table inet openinfra_vm_61000_61007 {\n  meta skuid 61000-61007 reject\n}\n"
                .to_vec(),
            stderr: Vec::new(),
        })
    }

    /// A watch on `answers`: the Agent's own VM range, with no saved list (the Agent reads none).
    fn test_watch(
        answers: Vec<std::io::Result<std::process::Output>>,
        executor: &VmExecutor,
    ) -> IsolationWatch {
        IsolationWatch {
            runner: Arc::new(NftAnswers(std::sync::Mutex::new(answers))),
            ids: ids::IdRange {
                start: 61000,
                end: 61007,
            },
            subnet: network::VmSubnet::parse("10.203.0.0/24", executor.settings.max_vm_workloads)
                .expect("subnet"),
            missing_passes: std::sync::atomic::AtomicU32::new(0),
            unanswered_passes: std::sync::atomic::AtomicU32::new(0),
            guard_passes: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// A stop for a workload with no record shuts down the VM under its key when the name
    /// file names that workload, and leaves a VM of another name alone.
    #[tokio::test]
    async fn a_stop_with_no_record_shuts_the_vm_under_its_key_down() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let key = handle_for_workload(&request.workload_id);
        // The path a stop takes when no record exists: the VM under its key is running, and its name
        // file names this workload.
        std::fs::write(
            cloud_hypervisor::name_file(&vm_executor.settings.vm_sockets_dir, &key),
            format!("openinfra-{}", request.workload_id),
        )
        .expect("name file");
        engine.observations.lock().expect("observations").insert(
            key.clone(),
            VmObservation {
                running: true,
                status: "running".to_string(),
            },
        );
        vm_executor
            .stop_unrecorded(&request.workload_id)
            .await
            .expect("the stop with no record");

        assert!(
            engine
                .stopped
                .lock()
                .expect("stopped")
                .iter()
                .any(|handle| handle == &key),
            "the VM under the workload's key is shut down"
        );
    }

    /// A flushed VM table is loaded again by the Agent in the same pass: the VM keeps running and
    /// nothing is shut down. The shared table is the watcher's, so it stays missing in this pass.
    #[tokio::test]
    async fn a_flushed_table_is_loaded_again_in_the_same_pass() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        // The VM's slot record, as a create writes it: its guard tables are looked for by slot.
        let key = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record")
            .vm_handle
            .expect("the VM's handle");
        std::fs::write(
            network::slot_file(&vm_executor.settings.vm_sockets_dir, &key),
            "0",
        )
        .expect("slot record");
        vm_executor.isolation = Some(test_watch(
            vec![
                nft_output(1),             // the table is listed: gone after the flush
                nft_output(0),             // the tables are listed: nft answers
                nft_output(0),             // this Agent's VM table is loaded again
                table_listing_with_rule(), // and the table is there, with this Agent's rule
                shared_listing(),          // and the shared table has its forward and input chains
            ],
            &vm_executor,
        ));

        vm_executor.watch_isolation().await.expect("pass");

        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Running,
            "a flushed table is loaded again; the VM is not shut down"
        );
        assert_eq!(
            vm_executor
                .isolation
                .as_ref()
                .expect("watch")
                .missing_passes
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    /// every VM executor on one LocalState takes the same operation lock; another state has its own.
    #[test]
    fn one_operation_lock_per_state() {
        let first = tempfile::tempdir().expect("dir");
        let second = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(first.path()).expect("state"));
        let other = Arc::new(LocalState::open(second.path()).expect("state"));
        let a = lock_for_state(&state);
        let b = lock_for_state(&state);
        assert!(Arc::ptr_eq(&a, &b), "the same state has one lock");
        assert!(
            !Arc::ptr_eq(&a, &lock_for_state(&other)),
            "another state has its own lock"
        );
    }

    /// A VM's long operation holds the lock; the isolation watch does not wait for it while
    /// every guard is in place.
    #[tokio::test]
    async fn the_watch_does_not_wait_for_a_vm_operation_when_every_guard_is_in_place() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let key = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record")
            .vm_handle
            .expect("the VM's handle");
        std::fs::write(
            network::slot_file(&vm_executor.settings.vm_sockets_dir, &key),
            "0",
        )
        .expect("slot record");
        vm_executor.isolation = Some(test_watch(
            (0..8).map(|_| table_listing_with_rule()).collect(),
            &vm_executor,
        ));
        // A deploy in progress, its download included, holds the operation lock.
        let operation = vm_executor.operation_lock.clone();
        let _held = operation.lock().await;

        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            vm_executor.watch_isolation(),
        )
        .await
        .expect("the watch is not held up by the operation")
        .expect("the pass");
    }

    /// A record that recovery read before a stop is not written back over that stop.
    #[tokio::test]
    async fn recovery_does_not_write_a_record_back_over_a_stop() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let read_before_the_stop = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        vm_executor.stop(&request.workload_id).await.expect("stop");

        vm_executor
            .store_recovered(&read_before_the_stop, WorkloadPhase::Running)
            .await
            .expect("the write of the recovery");
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Stopped,
            "a stopped record is not written back as it was read"
        );
    }

    /// A record that recovery read as Running is not written back as Running after a shutdown that
    /// kept its disk left it Failed.
    #[tokio::test]
    async fn recovery_does_not_revive_a_vm_that_was_shut_down_meanwhile() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let read = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        let mut shut_down = read.clone();
        shut_down.phase = WorkloadPhase::Failed;
        vm_executor
            .state
            .store_workload(&shut_down)
            .expect("the shutdown");

        vm_executor
            .store_recovered(&read, WorkloadPhase::Running)
            .await
            .expect("the write of the recovery");
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Failed,
            "a VM shut down meanwhile is not written back as Running"
        );
    }

    /// A download that does not answer for a while, after the first one.
    struct GatedFetcher {
        first: Vec<u8>,
        second: Vec<u8>,
        calls: std::sync::atomic::AtomicUsize,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl ImageFetcher for GatedFetcher {
        async fn fetch_to_file(
            &self,
            _url: &str,
            dest: &std::path::Path,
        ) -> Result<String, ExecutorError> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let bytes = if call == 0 {
                &self.first
            } else {
                self.started.notify_one();
                self.release.notified().await;
                &self.second
            };
            std::fs::write(dest, bytes)
                .map_err(|error| ExecutorError::Engine(format!("fake write: {error}")))?;
            Ok(hex::encode(<[u8; 32]>::from(sha2::Sha256::digest(bytes))))
        }
    }

    /// A download of one VM does not hold up the stop of another.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_download_does_not_hold_up_another_vms_stop() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes.clone(), 4, cache);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        // The second VM's image has its own digest, so it is downloaded and not taken from the cache.
        let second_bytes = b"a second image, not a qcow2 file".to_vec();
        let second_digest = hex::encode(<[u8; 32]>::from(sha2::Sha256::digest(&second_bytes)));
        vm_executor.image_fetcher = Arc::new(GatedFetcher {
            first: bytes,
            second: second_bytes,
            calls: std::sync::atomic::AtomicUsize::new(0),
            started: started.clone(),
            release: release.clone(),
        });
        let vm_executor = Arc::new(vm_executor);
        let first = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor
            .deploy(first.clone())
            .await
            .expect("the first VM");

        let second = request(Uuid::new_v4(), Uuid::new_v4(), &second_digest);
        let deploying = {
            let vm_executor = vm_executor.clone();
            let second = second.clone();
            tokio::spawn(async move { vm_executor.deploy(second).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), started.notified())
            .await
            .expect("the second VM's download starts");

        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            vm_executor.stop(&first.workload_id),
        )
        .await
        .expect("the stop is not held up by the download")
        .expect("the stop");
        release.notify_one();
        let _ = deploying.await;
    }

    /// A workload given up while its download runs is not started when the download ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_workload_given_up_during_its_download_is_not_started() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes.clone(), 4, cache);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let second_bytes = b"a second image, given up during its download".to_vec();
        let second_digest = hex::encode(<[u8; 32]>::from(sha2::Sha256::digest(&second_bytes)));
        vm_executor.image_fetcher = Arc::new(GatedFetcher {
            first: bytes,
            second: second_bytes,
            calls: std::sync::atomic::AtomicUsize::new(0),
            started: started.clone(),
            release: release.clone(),
        });
        let vm_executor = Arc::new(vm_executor);
        let first = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(first).await.expect("the first VM");
        let created_before = engine.created.lock().expect("created").len();

        let second = request(Uuid::new_v4(), Uuid::new_v4(), &second_digest);
        let deploying = {
            let vm_executor = vm_executor.clone();
            let second = second.clone();
            tokio::spawn(async move { vm_executor.deploy(second).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), started.notified())
            .await
            .expect("the second VM's download starts");
        vm_executor
            .state
            .give_up_workload(&second.workload_id)
            .expect("give up the second workload");
        release.notify_one();

        let outcome = deploying.await.expect("the deploy task");
        assert!(
            outcome.is_err(),
            "a workload given up meanwhile is not deployed"
        );
        assert_eq!(
            engine.created.lock().expect("created").len(),
            created_before,
            "no VM is created for it"
        );
    }

    /// A failed VM kept with its handle, deployed again, is not started when a stop during its download
    /// has given it up.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_vm_given_up_during_its_redeploy_download_is_not_started() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes.clone(), 4, cache);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        vm_executor.image_fetcher = Arc::new(GatedFetcher {
            first: bytes.clone(),
            second: bytes,
            calls: std::sync::atomic::AtomicUsize::new(0),
            started: started.clone(),
            release: release.clone(),
        });
        let vm_executor = Arc::new(vm_executor);
        let first = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor
            .deploy(first.clone())
            .await
            .expect("the first VM");

        // The VM fails: its record keeps its handle, and the VMM is not running.
        let mut failed = vm_executor
            .state
            .workload(&first.workload_id)
            .expect("record");
        let handle = failed.vm_handle.clone().expect("the handle");
        failed.phase = WorkloadPhase::Failed;
        vm_executor
            .state
            .store_workload(&failed)
            .expect("the failure");
        engine.observations.lock().expect("observations").insert(
            handle.clone(),
            VmObservation {
                running: false,
                status: "stopped".to_string(),
            },
        );
        let starts_before = engine.started.lock().expect("started").len();

        // The cached copy goes, so the redeploy downloads the image again.
        std::fs::remove_file(
            directory
                .path()
                .join("cache")
                .join(format!("{digest}.qcow2")),
        )
        .expect("the cached image");

        let redeploying = {
            let vm_executor = vm_executor.clone();
            let first = first.clone();
            tokio::spawn(async move { vm_executor.deploy(first).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), started.notified())
            .await
            .expect("the redeploy's download starts");
        vm_executor
            .state
            .give_up_workload(&first.workload_id)
            .expect("give up the workload");
        release.notify_one();

        let outcome = redeploying.await.expect("the redeploy task");
        assert!(outcome.is_err(), "a VM given up meanwhile is not started");
        assert_eq!(
            engine.started.lock().expect("started").len(),
            starts_before,
            "no VMM is started for it"
        );
        let after = vm_executor
            .state
            .workload(&first.workload_id)
            .expect("record");
        assert_eq!(after.phase, WorkloadPhase::Failed, "it stays failed");
        assert_eq!(
            after.vm_handle.as_deref(),
            Some(handle.as_str()),
            "its handle is kept"
        );
    }

    /// The download's promise is the larger of the VM disk limit and the image maximum.
    #[tokio::test]
    async fn a_download_is_promised_the_image_maximum_whatever_the_disk_limit() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, _digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine, directory.path(), bytes, 4, cache);
        vm_executor.test_reservation = None;
        vm_executor.settings.vm_disk_limit_bytes = 1 << 30;
        assert_eq!(
            vm_executor.download_reservation(),
            image::MAX_IMAGE_BYTES,
            "a limit below the image maximum does not shrink the promise"
        );
    }

    /// A download under way counts against the disk reservation of a new VM.
    #[tokio::test]
    async fn a_download_under_way_counts_against_the_disk_reservation() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, _digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine, directory.path(), bytes, 4, cache);
        assert!(vm_executor.check_disk_reservation().is_ok());

        let promise = vm_executor.promise_download(1 << 50);
        assert!(
            vm_executor.check_disk_reservation().is_err(),
            "a promised download larger than the free disk refuses the reservation"
        );
        drop(promise);
        assert!(vm_executor.check_disk_reservation().is_ok());
    }

    /// The name file under a workload's own key decides a stop with no record while no VM backend is
    /// bound: present or unreadable is the error, absent is no VM.
    #[test]
    fn a_name_file_under_the_workloads_key_is_what_a_stop_with_no_record_looks_for() {
        let directory = tempfile::tempdir().expect("dir");
        let workload_id = Uuid::new_v4().to_string();
        assert!(!name_file_of_workload_present(directory.path(), &workload_id).expect("read"));
        let key = handle_for_workload(&workload_id);
        std::fs::write(
            cloud_hypervisor::name_file(directory.path(), &key),
            format!("openinfra-{workload_id}"),
        )
        .expect("name file");
        assert!(name_file_of_workload_present(directory.path(), &workload_id).expect("read"));
        assert!(
            !name_file_of_workload_present(directory.path(), &Uuid::new_v4().to_string())
                .expect("read")
        );
    }

    /// A guard that cannot be loaded again shuts down only its own VM, and only on the
    /// second pass in a row; the VM beside it keeps running.
    #[tokio::test]
    async fn a_guard_that_fails_twice_shuts_down_only_its_own_vm() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let broken = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        let healthy = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(broken.clone()).await.expect("deploy");
        vm_executor.deploy(healthy.clone()).await.expect("deploy");
        vm_executor.isolation = Some(test_watch(vec![], &vm_executor));
        let watch = vm_executor.isolation.take().expect("watch");

        vm_executor
            .shut_down_unguarded(
                &watch,
                vec![(broken.workload_id.clone(), "no slot".to_string())],
            )
            .await
            .expect("first pass");
        assert_eq!(
            vm_executor
                .state
                .workload(&broken.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Running,
            "one pass is not yet a shutdown"
        );

        vm_executor
            .shut_down_unguarded(
                &watch,
                vec![(broken.workload_id.clone(), "no slot".to_string())],
            )
            .await
            .expect("second pass");
        assert_ne!(
            vm_executor
                .state
                .workload(&broken.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Running,
            "the second pass in a row shuts the broken VM down"
        );
        assert_eq!(
            vm_executor
                .state
                .workload(&healthy.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Running,
            "the VM beside it keeps running"
        );
    }

    /// A load that fails on two passes in a row shuts the VM down, with its disk kept.
    #[tokio::test]
    async fn a_load_that_fails_twice_shuts_the_vm_down_with_its_disk_kept() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let pass = || vec![nft_output(1), nft_output(0), nft_output(1)];
        vm_executor.isolation = Some(test_watch(
            {
                let mut both = pass();
                both.extend(pass());
                both
            },
            &vm_executor,
        ));

        vm_executor.watch_isolation().await.expect("first pass");
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Running
        );
        vm_executor.watch_isolation().await.expect("second pass");
        assert_ne!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record")
                .phase,
            WorkloadPhase::Running
        );
        assert_eq!(
            vms_holding_capacity(&vm_executor.state, &vm_executor.settings.vm_sockets_dir)
                .expect("room"),
            vec![request.workload_id.clone()],
            "the disk is kept"
        );
    }

    /// A VM shut down for want of isolation is not started again by a repeated deploy while the
    /// table is still missing, and its disk stays.
    #[tokio::test]
    async fn a_kept_vm_is_not_started_again_without_its_isolation() {
        let (_d, _c, engine, mut vm_executor, handle, request) = running_vm().await;
        vm_executor
            .stop_keeping_volumes(&request.workload_id)
            .await
            .expect("shut down, disk kept");
        engine.started.lock().expect("started").clear();
        vm_executor.isolation = Some(test_watch(vec![nft_output(1), nft_output(0)], &vm_executor));

        let refused = vm_executor
            .deploy(request.clone())
            .await
            .expect_err("refused");
        assert!(refused.to_string().contains("isolation"), "{refused}");
        assert!(engine.started.lock().expect("started").is_empty());
        assert!(engine.removed.lock().expect("removed").is_empty());
        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.vm_handle, Some(handle));
        assert_eq!(record.phase, WorkloadPhase::Failed);
    }

    /// A table missing on two lease passes in a row shuts the running VM down, and the
    /// first missing pass does nothing on its own.
    #[tokio::test]
    async fn a_missing_isolation_table_on_two_passes_shuts_the_vm_down_with_its_disk() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let mut vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        vm_executor.deploy(request.clone()).await.expect("deploy");
        // Each pass: the table listing fails, and the tables listing answers without it.
        vm_executor.isolation = Some(test_watch(
            vec![nft_output(1), nft_output(0), nft_output(1), nft_output(0)],
            &vm_executor,
        ));
        let state = &vm_executor.state;
        assert_eq!(
            state.workload(&request.workload_id).expect("record").phase,
            WorkloadPhase::Running
        );

        vm_executor.watch_isolation().await.expect("first pass");
        assert_eq!(
            state.workload(&request.workload_id).expect("record").phase,
            WorkloadPhase::Running,
            "one missing pass is not yet a shutdown"
        );
        vm_executor.watch_isolation().await.expect("second pass");
        assert_ne!(
            state.workload(&request.workload_id).expect("record").phase,
            WorkloadPhase::Running,
            "two missing passes shut the VM down"
        );
        // Disk kept: the VM's record still holds its disk, so the room is not given away.
        assert_eq!(
            vms_holding_capacity(state, &vm_executor.settings.vm_sockets_dir).expect("room"),
            vec![request.workload_id.clone()]
        );
    }

    #[tokio::test]
    async fn enforce_lease_expiry_stops_a_vm_past_its_lease_end() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        request.lease_end = 1_700_000_000;
        vm_executor.deploy(request.clone()).await.expect("deploy");
        let state = &vm_executor.state;
        state.enable_term_end_marks();
        let mut record = state.workload(&request.workload_id).expect("record");
        record.lease_id = "7".to_string();
        state.store_workload(&record).expect("store");
        state.note_term_over(&request.workload_id, 7).expect("note");

        let stopped = vm_executor
            .enforce_lease_expiry(UNIX_EPOCH + std::time::Duration::from_secs(1_700_001_000))
            .await
            .expect("enforce lease expiry");

        assert_eq!(stopped, vec![request.workload_id.clone()]);
        // It ran until its term ended (ADR-039 Amendment 7).
        assert_eq!(
            state.term_ends().expect("marks"),
            vec![(request.workload_id.clone(), 7)]
        );
        assert_eq!(engine.stopped.lock().expect("stopped lock").len(), 1);
    }

    #[tokio::test]
    async fn a_lost_vm_that_answers_again_is_taken_back() {
        for (running, given_up, expected) in [
            (Some(true), false, WorkloadPhase::Running),
            (Some(false), false, WorkloadPhase::Failed),
            (None, false, WorkloadPhase::Lost),
            (Some(true), true, WorkloadPhase::Lost),
        ] {
            let directory = tempfile::tempdir().expect("dir");
            let cache = directory.path().join("cache");
            let (bytes, digest) = image_fixture();
            let engine = Arc::new(FakeVmEngine::default());
            let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
            let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
            let handle = vm_executor.deploy(request.clone()).await.expect("deploy");
            let state = &vm_executor.state;
            let mut record = state.workload(&request.workload_id).expect("record");
            record.phase = WorkloadPhase::Lost;
            record.egress_mbps = 10;
            record.rate_limited = true;
            state.store_workload(&record).expect("store");
            if given_up {
                state.give_up_workload(&request.workload_id).expect("mark");
            }
            engine.rate_limit_calls.lock().expect("calls").clear();
            {
                let mut observations = engine.observations.lock().expect("observations");
                match running {
                    Some(running) => {
                        observations.get_mut(&handle).expect("observed").running = running;
                    }
                    None => {
                        observations.remove(&handle);
                    }
                }
            }

            let found = vm_executor.recheck_lost().await.expect("recheck");

            let phase = state.workload(&request.workload_id).expect("record").phase;
            assert_eq!(phase, expected, "{running:?} {given_up}");
            assert_eq!(found.is_empty(), phase == WorkloadPhase::Lost);
            let limited = engine.rate_limit_calls.lock().expect("calls").clone();
            assert_eq!(limited == [(handle, 10)], phase == WorkloadPhase::Running);
            assert!(engine.removed.lock().expect("removed lock").is_empty());
        }
    }

    #[tokio::test]
    async fn a_lost_or_failed_vm_that_runs_is_stopped_and_keeps_its_disk() {
        for phase in [WorkloadPhase::Lost, WorkloadPhase::Failed] {
            let directory = tempfile::tempdir().expect("dir");
            let cache = directory.path().join("cache");
            let (bytes, digest) = image_fixture();
            let engine = Arc::new(FakeVmEngine::default());
            let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
            let request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
            let handle = vm_executor.deploy(request.clone()).await.expect("deploy");
            let mut record = vm_executor
                .state
                .workload(&request.workload_id)
                .expect("record");
            record.phase = phase;
            vm_executor.state.store_workload(&record).expect("record");

            vm_executor
                .stop_keeping_volumes(&request.workload_id)
                .await
                .expect("stop");

            assert!(
                !engine.inspect(&handle).await.expect("kept").running,
                "{phase:?}"
            );
            assert!(engine.removed.lock().expect("removed lock").is_empty());
        }
    }

    #[tokio::test]
    async fn a_vm_stopped_for_good_keeps_its_disk_until_a_stop_or_its_leases_end() {
        for tenant_stops in [true, false] {
            let directory = tempfile::tempdir().expect("dir");
            let cache = directory.path().join("cache");
            let (bytes, digest) = image_fixture();
            let engine = Arc::new(FakeVmEngine::default());
            let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
            let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
            request.lease_end = 1_700_000_000;
            let handle = vm_executor.deploy(request.clone()).await.expect("deploy");
            let at = |seconds| UNIX_EPOCH + std::time::Duration::from_secs(seconds);
            let removed = || engine.removed.lock().expect("removed lock").clone();

            vm_executor
                .stop_keeping_volumes(&request.workload_id)
                .await
                .expect("stopped");
            vm_executor
                .enforce_lease_expiry(at(1_699_999_999))
                .await
                .expect("expiry");
            assert!(!engine.inspect(&handle).await.expect("kept").running);
            assert!(removed().is_empty());

            if tenant_stops {
                vm_executor.stop(&request.workload_id).await.expect("stop");
            } else {
                vm_executor
                    .enforce_lease_expiry(at(1_700_001_000))
                    .await
                    .expect("expiry");
            }
            assert_eq!(removed(), [handle]);
            assert_eq!(
                vm_executor
                    .state
                    .workload(&request.workload_id)
                    .expect("record")
                    .phase,
                WorkloadPhase::Stopped
            );
        }
    }

    #[tokio::test]
    async fn a_vm_of_another_chain_waits_for_the_operator_then_stops_and_is_kept() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        request.lease_end = 3600;
        vm_executor.deploy(request.clone()).await.expect("deploy");
        vm_executor
            .state
            .settle_workload_chain(
                &request.workload_id,
                agent_core::local_state::RecordChain::Genesis([0xaa; 32]),
            )
            .expect("settle");
        vm_executor.state.bind_chain([0xbb; 32]).expect("bind");
        let pass = |seconds| {
            vm_executor.enforce_lease_expiry(UNIX_EPOCH + std::time::Duration::from_secs(seconds))
        };
        let removed = || engine.removed.lock().expect("removed lock").len();

        assert!(pass(0).await.expect("pass").is_empty());
        vm_executor
            .state
            .confirm_chain([0xbb; 32])
            .expect("confirm");
        assert_eq!(
            pass(0).await.expect("pass"),
            vec![request.workload_id.clone()]
        );
        assert_eq!(engine.stopped.lock().expect("stopped lock").len(), 1);
        assert!(pass(24 * 3600 - 1).await.expect("pass").is_empty());
        assert_eq!(removed(), 0);
        pass(24 * 3600).await.expect("pass");
        assert_eq!(removed(), 1);
        assert_eq!(
            vm_executor
                .state
                .workload(&request.workload_id)
                .expect("the record is kept")
                .phase,
            WorkloadPhase::Stopped
        );
    }

    // --- ADR-033 §5 / issue #176 point 1: rate-limit wiring into
    // VmExecutor's deploy()/recover(), mirroring lib.rs's identical
    // Docker-path tests.

    #[tokio::test]
    async fn deploy_applies_the_rate_limit_once_the_vm_is_confirmed_running() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        request.egress_mbps = 50;

        let handle = vm_executor.deploy(request.clone()).await.expect("deploy");

        let calls = engine.rate_limit_calls.lock().expect("rate limit calls");
        assert_eq!(calls.as_slice(), &[(handle.clone(), 50)]);
        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert!(record.rate_limited);
    }

    #[tokio::test]
    async fn deploy_holds_a_vm_with_no_declared_limit_to_the_providers_default() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        // egress_mbps left at request()'s default of 0.
        vm_executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4(), &digest))
            .await
            .expect("deploy");

        let calls = engine.rate_limit_calls.lock().expect("rate limit calls");
        assert_eq!(calls.len(), 1, "one ceiling, from the default: {calls:?}");
        assert_eq!(calls[0].1, vm_executor.settings.default_egress_mbps);
    }

    #[tokio::test]
    async fn deploy_succeeds_even_when_the_rate_limit_application_fails() {
        // ADR-025 §3's reasoning, reused verbatim for VMs: a rate_limit()
        // failure must never fail deploy() or mark the VM Failed -- it is
        // already confirmed running and consuming real resources.
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        // FakeVmEngine's handle is only known after create() runs, so the
        // failure is pre-registered against every handle this test's
        // single deploy() will ever produce -- the first (and only) one.
        engine
            .rate_limit_failures
            .lock()
            .expect("rate limit failures lock")
            .insert(
                "oinfra00000001".to_string(),
                "tc: RTNETLINK answers: Permission denied".to_string(),
            );
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        request.egress_mbps = 50;

        let handle = vm_executor
            .deploy(request.clone())
            .await
            .expect("deploy must succeed despite the tc failure");

        assert_eq!(handle, "oinfra00000001");
        let record = vm_executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert!(
            !record.rate_limited,
            "a failed rate_limit() must leave rate_limited false so it is retried"
        );
    }

    #[tokio::test]
    async fn recover_reapplies_a_rate_limit_that_never_succeeded() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        engine
            .rate_limit_failures
            .lock()
            .expect("rate limit failures lock")
            .insert(
                "oinfra00000001".to_string(),
                "tc: RTNETLINK answers: Permission denied".to_string(),
            );
        let mut request = request(Uuid::new_v4(), Uuid::new_v4(), &digest);
        request.egress_mbps = 50;
        let workload_id = request.workload_id.clone();
        {
            let vm_executor = executor(
                engine.clone(),
                directory.path(),
                bytes.clone(),
                4,
                cache.clone(),
            );
            vm_executor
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
            .remove("oinfra00000001");
        let recovered = executor(engine.clone(), directory.path(), bytes, 4, cache);
        recovered.recover().await.expect("recover");

        let calls = engine
            .rate_limit_calls
            .lock()
            .expect("rate limit calls lock")
            .clone();
        assert_eq!(
            calls.len(),
            2,
            "recover() must reapply the rate limit for a running-but-not-yet-limited VM: {calls:?}"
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

    // --- agent_api::Executor impl: the proto DeployRequest conversion
    // path issue #168 point 3 adds (RoutingExecutor's own tests in
    // agent-executor's lib.rs cover dispatch; these cover VmExecutor's
    // own trait-boundary conversion logic).

    fn proto_vm_deploy_request(workload_id: &str, digest: &str) -> agent_api::proto::DeployRequest {
        agent_api::proto::DeployRequest {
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
                vm_image_sha256: digest.to_string(),
            }),
            volumes: Vec::new(),
            security_context: None,
            workload_definition: Vec::new(),
            scheduling_block_hash: Vec::new(),
            secrets: Vec::new(),
            image_signatures: Vec::new(),
        }
    }

    #[test]
    fn a_vm_request_with_secrets_is_refused() {
        let mut request = proto_vm_deploy_request(&Uuid::new_v4().to_string(), "digest");
        request.secrets = vec![agent_api::proto::SecretFile {
            name: "a".to_string(),
            value: b"v".to_vec(),
        }];
        let error = VmDeployRequest::try_from_proto(&request).expect_err("refused");
        assert!(error.to_string().contains("secrets are not supported"));
    }

    /// Even with no rule, which means that nothing may pass.
    #[test]
    fn a_vm_request_with_security_groups_is_refused() {
        let mut request = proto_vm_deploy_request(&Uuid::new_v4().to_string(), "digest");
        request.security_context = Some(agent_api::proto::PortSecurityContext::default());
        let error = VmDeployRequest::try_from_proto(&request).expect_err("refused");
        assert!(error
            .to_string()
            .contains("security groups are not supported"));
    }

    #[tokio::test]
    async fn executor_trait_deploy_converts_the_proto_request_and_deploys_a_vm() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let workload_id = Uuid::new_v4().to_string();

        let handle = Executor::deploy(&vm_executor, proto_vm_deploy_request(&workload_id, &digest))
            .await
            .expect("Executor::deploy via the proto conversion path");

        assert!(!handle.is_empty());
        assert_eq!(engine.created.lock().expect("created lock").len(), 1);
        let created = engine.created.lock().expect("created lock");
        assert_eq!(created[0].vcpus, 2);
        assert_eq!(created[0].memory_mb, 1024);
    }

    #[tokio::test]
    async fn executor_trait_deploy_rejects_a_fractional_vcpu_count() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let mut request = proto_vm_deploy_request(&Uuid::new_v4().to_string(), &digest);
        request.limits.as_mut().expect("limits").cpu_cores = 1.5;

        let result = Executor::deploy(&vm_executor, request).await;

        assert!(result.is_err());
        assert!(
            engine.created.lock().expect("created lock").is_empty(),
            "a fractional vcpu count must reject before ever reaching the engine"
        );
    }

    #[tokio::test]
    async fn executor_trait_deploy_rejects_a_request_with_no_vm_spec() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let mut request = proto_vm_deploy_request(&Uuid::new_v4().to_string(), &digest);
        request.vm = None;

        let result = Executor::deploy(&vm_executor, request).await;

        assert!(result.is_err());
        assert!(engine.created.lock().expect("created lock").is_empty());
    }

    #[tokio::test]
    async fn executor_trait_get_status_reports_deploying_then_running_then_completed() {
        let directory = tempfile::tempdir().expect("dir");
        let cache = directory.path().join("cache");
        let (bytes, digest) = image_fixture();
        let engine = Arc::new(FakeVmEngine::default());
        let vm_executor = executor(engine.clone(), directory.path(), bytes, 4, cache);
        let workload_id = Uuid::new_v4().to_string();

        Executor::deploy(&vm_executor, proto_vm_deploy_request(&workload_id, &digest))
            .await
            .expect("deploy");
        let running = Executor::get_status(&vm_executor, &workload_id)
            .await
            .expect("status while running");
        assert_eq!(
            running.state,
            agent_api::proto::get_workload_status_response::State::Running as i32
        );

        vm_executor.stop(&workload_id).await.expect("stop");
        let completed = Executor::get_status(&vm_executor, &workload_id)
            .await
            .expect("status after stop");
        assert_eq!(
            completed.state,
            agent_api::proto::get_workload_status_response::State::Completed as i32
        );
    }
}

/// The effective user id of this process.
fn unsafe_effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// VH86: the VM folder must be safe to hand VM files to. The path is walked from `/`:
/// every part must be a real directory (no link anywhere, a trailing `/` included), owned by
/// root, and writable by neither its group nor others. One exception: a sticky parent such as
/// /tmp may hold the folder, but only when the folder already exists and is root's.
/// A folder that does not exist yet is made by `make_vm_folder`, with an explicit 0755.
pub(crate) fn check_vm_folder(folder: &std::path::Path) -> Result<(), ExecutorError> {
    check_vm_folder_below(folder, std::path::Path::new("/"), 0)
}

/// The walk of `check_vm_folder`, starting at `from`: the parts above `from` are not checked.
/// Only the tests start below `/`, because /tmp, where they keep their folders, is sticky.
/// `owner` is the uid each checked part must belong to: root for the Agent, the test's own
/// account for the tests, which run as an ordinary user on CI.
fn check_vm_folder_below(
    folder: &std::path::Path,
    from: &std::path::Path,
    owner: u32,
) -> Result<(), ExecutorError> {
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Component, PathBuf};
    let refuse = |why: String| {
        Err(ExecutorError::InvalidRequest(format!(
            "the VM backend is refused: {why}"
        )))
    };
    if !folder.is_absolute() {
        return refuse(format!(
            "the VM folder {} is not an absolute path",
            folder.display()
        ));
    }
    let parts: Vec<Component> = folder.components().collect();
    // the path as lstat must see it: a trailing / would make lstat follow a link
    let folder: PathBuf = parts.iter().collect();
    let folder = folder.as_path();
    let from_parts = from.components().count();
    if parts
        .iter()
        .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return refuse(format!(
            "the VM folder {} has a . or .. part",
            folder.display()
        ));
    }
    // symlink_metadata, not metadata: a link is refused as a link, never followed.
    let lstat = |path: &std::path::Path| std::fs::symlink_metadata(path);
    let Some((_, ancestors)) = parts.split_last() else {
        return refuse(format!("the VM folder {} has no root", folder.display()));
    };
    // the folder itself: absent (to be made), or a real root-owned directory closed to others
    let folder_meta = match lstat(folder) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(ExecutorError::Engine(format!(
                "the VM folder {} cannot be checked: {error}",
                folder.display()
            )))
        }
    };
    let folder_is_safe = match &folder_meta {
        None => false,
        Some(meta) => {
            if meta.file_type().is_symlink() {
                return refuse(format!(
                    "the VM folder {} is a link; use a real folder",
                    folder.display()
                ));
            }
            if !meta.is_dir() {
                return refuse(format!(
                    "the VM folder {} is not a directory",
                    folder.display()
                ));
            }
            if meta.uid() != owner {
                return refuse(format!(
                    "the VM folder {} is owned by uid {}, not uid {owner}",
                    folder.display(),
                    meta.uid()
                ));
            }
            if meta.mode() & 0o022 != 0 {
                return refuse(format!(
                    "the VM folder {} is writable by its group or others; use mode 0755",
                    folder.display()
                ));
            }
            true
        }
    };
    // every part above the folder, from / down
    let mut prefix = PathBuf::new();
    for (index, part) in ancestors.iter().enumerate() {
        prefix.push(part);
        if index + 1 < from_parts {
            continue;
        }
        let meta = match lstat(&prefix) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return refuse(format!(
                    "the VM folder's parent {} does not exist",
                    prefix.display()
                ))
            }
            Err(error) => {
                return Err(ExecutorError::Engine(format!(
                    "the VM folder's parent {} cannot be checked: {error}",
                    prefix.display()
                )))
            }
        };
        if meta.file_type().is_symlink() {
            return refuse(format!(
                "{} is a link on the path to the VM folder",
                prefix.display()
            ));
        }
        if !meta.is_dir() {
            return refuse(format!(
                "{} on the path to the VM folder is not a directory",
                prefix.display()
            ));
        }
        if meta.uid() != owner {
            return refuse(format!(
                "{} on the path to the VM folder is owned by uid {}, not uid {owner}",
                prefix.display(),
                meta.uid()
            ));
        }
        let sticky = meta.mode() & 0o1000 != 0;
        if meta.mode() & 0o022 != 0 && !(sticky && folder_is_safe) {
            return refuse(format!(
                "{} on the path to the VM folder is writable by its group or others",
                prefix.display()
            ));
        }
    }
    Ok(())
}

/// VH86: makes the VM folder with an explicit 0755 (not the umask). Its parent must exist:
/// `check_vm_folder` refuses a missing parent, so none is made here.
pub(crate) fn make_vm_folder(folder: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    match std::fs::DirBuilder::new().mode(0o755).create(folder) {
        // a folder that is already there is kept as it is: connect checked it
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && folder.is_dir() => {
            Ok(())
        }
        other => other,
    }
}

/// the VM backend hands each VM's files to the VMM account, which only root can do.
/// A non-root Agent refuses to start the backend and says which right is missing.
pub(crate) fn check_agent_privilege(effective_uid: u32) -> Result<(), ExecutorError> {
    if effective_uid != 0 {
        return Err(ExecutorError::Engine(format!(
            "the VM backend is refused: the Agent runs as uid {effective_uid}, and it needs root \
             to hand VM files to the VMM account; run the Agent as root or leave \
             OPENINFRA_AGENT_VM_ENABLED off"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod vm_folder_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// The test's own account: the folders it makes belong to it, root or not.
    fn me() -> u32 {
        unsafe_effective_uid()
    }

    /// A scratch base for one test, made 0755 and removed when the test ends. The walk starts
    /// here, not at /tmp, which is sticky and writable by others.
    struct Base(PathBuf);
    impl Base {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("vh86-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            Base(dir)
        }
        fn folder(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
        fn check(&self, folder: &std::path::Path) -> Result<(), ExecutorError> {
            check_vm_folder_below(folder, &self.0, me())
        }
        fn refused(&self, folder: &std::path::Path, text: &str) {
            let error = self.check(folder).expect_err("the folder must be refused");
            assert!(error.to_string().contains(text), "{error}");
        }
    }
    impl Drop for Base {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn mode(path: &std::path::Path, bits: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    }

    #[test]
    fn a_missing_folder_under_a_closed_parent_is_allowed_and_made_at_0755() {
        let base = Base::new("missing");
        let folder = base.folder("vm-sockets");
        assert!(base.check(&folder).is_ok());
        make_vm_folder(&folder).unwrap();
        let made = std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777;
        assert_eq!(made, 0o755);
    }

    #[test]
    fn a_missing_parent_is_refused() {
        let base = Base::new("no-parent");
        base.refused(&base.folder("gone/vm-sockets"), "does not exist");
    }

    #[test]
    fn a_parent_writable_by_others_is_refused() {
        let base = Base::new("open-parent");
        let parent = base.folder("parent");
        std::fs::create_dir(&parent).unwrap();
        mode(&parent, 0o777);
        base.refused(
            &parent.join("vm-sockets"),
            "writable by its group or others",
        );
    }

    #[test]
    fn a_parent_writable_by_its_group_is_refused() {
        let base = Base::new("group-parent");
        let parent = base.folder("parent");
        std::fs::create_dir(&parent).unwrap();
        mode(&parent, 0o775);
        base.refused(
            &parent.join("vm-sockets"),
            "writable by its group or others",
        );
    }

    #[test]
    fn a_folder_writable_by_its_group_is_refused() {
        let base = Base::new("group-folder");
        let folder = base.folder("vm-sockets");
        std::fs::create_dir(&folder).unwrap();
        mode(&folder, 0o775);
        base.refused(&folder, "writable by its group or others");
    }

    #[test]
    fn a_link_as_the_folder_is_refused_and_not_followed() {
        let base = Base::new("link");
        let target = base.folder("target");
        std::fs::create_dir(&target).unwrap();
        let link = base.folder("vm-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        base.refused(&link, "is a link");
    }

    #[test]
    fn a_link_with_a_trailing_slash_is_refused() {
        let base = Base::new("link-slash");
        let target = base.folder("target");
        std::fs::create_dir(&target).unwrap();
        let link = base.folder("vm-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        base.refused(&PathBuf::from(format!("{}/", link.display())), "is a link");
    }

    #[test]
    fn a_link_in_the_middle_of_the_path_is_refused() {
        let base = Base::new("link-middle");
        let target = base.folder("target");
        std::fs::create_dir(&target).unwrap();
        let link = base.folder("hop");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        base.refused(&link.join("vm-sockets"), "is a link on the path");
    }

    #[test]
    fn a_file_in_place_of_the_folder_is_refused() {
        let base = Base::new("file");
        let file = base.folder("vm-sockets");
        std::fs::write(&file, b"x").unwrap();
        base.refused(&file, "not a directory");
    }

    #[test]
    fn a_relative_path_or_a_dot_part_is_refused() {
        let error = check_vm_folder(std::path::Path::new("vm-sockets")).expect_err("relative");
        assert!(
            error.to_string().contains("not an absolute path"),
            "{error}"
        );
        let error = check_vm_folder(std::path::Path::new("/tmp/../etc/vm")).expect_err("dot part");
        assert!(error.to_string().contains("a . or .. part"), "{error}");
    }

    #[test]
    fn a_folder_under_a_sticky_parent_is_allowed_only_when_it_exists_and_is_owned_by_the_owner() {
        let base = Base::new("sticky");
        let parent = base.folder("parent");
        std::fs::create_dir(&parent).unwrap();
        mode(&parent, 0o1777);
        let folder = parent.join("vm-sockets");
        // the parent is sticky: a folder that does not exist yet is refused
        base.refused(&folder, "writable by its group or others");
        std::fs::create_dir(&folder).unwrap();
        mode(&folder, 0o755);
        assert!(base.check(&folder).is_ok());
    }

    #[test]
    fn a_folder_owned_by_another_account_is_refused() {
        if unsafe_effective_uid() != 0 {
            return; // handing a folder to another account needs root
        }
        let base = Base::new("other-account");
        let folder = base.folder("vm-sockets");
        std::fs::create_dir(&folder).unwrap();
        std::os::unix::fs::chown(&folder, Some(1000), None).unwrap();
        base.refused(&folder, "owned by uid 1000");
    }
}

#[cfg(test)]
mod privilege_tests {
    use super::*;

    /// a non-root Agent refuses the VM backend and the message names the missing right.
    #[test]
    fn a_non_root_agent_refuses_the_vm_backend_and_names_the_right() {
        let error = check_agent_privilege(1001).expect_err("non-root is refused");
        let ExecutorError::Engine(message) = error else {
            panic!("expected an engine refusal, got {error:?}");
        };
        assert!(message.contains("needs root"), "{message}");
        assert!(message.contains("uid 1001"), "{message}");
        assert!(check_agent_privilege(0).is_ok());
    }
}

#[cfg(test)]
mod chain_read_tests {
    use super::*;
    use agent_chain::payout::{billing_limits_storage_key, decode_billing_limits};

    /// A chain that answers only the storage key it is given; every other method is unused here.
    struct StorageOnlyChain {
        key: Vec<u8>,
        value: Option<Vec<u8>>,
    }

    /// The encoding `decode_billing_limits` reads: cpu (u32), ram (u64), storage (u64),
    /// network (u64), funded_at (u64), all little-endian.
    fn limits_bytes(cpu: u32, ram: u64, storage_gb: u64, network: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&cpu.to_le_bytes());
        bytes.extend_from_slice(&ram.to_le_bytes());
        bytes.extend_from_slice(&storage_gb.to_le_bytes());
        bytes.extend_from_slice(&network.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes
    }

    #[async_trait]
    impl agent_chain::ChainVerifier for StorageOnlyChain {
        fn source_name(&self) -> &'static str {
            "storage-only test chain"
        }
        async fn finalized_head(
            &self,
        ) -> Result<agent_chain::FinalizedHead, agent_chain::ChainError> {
            unimplemented!("not used by the ordered-storage read")
        }
        async fn runtime_version(
            &self,
        ) -> Result<agent_chain::RuntimeVersionInfo, agent_chain::ChainError> {
            unimplemented!("not used by the ordered-storage read")
        }
        async fn lag_status(&self) -> Result<agent_chain::LagStatus, agent_chain::ChainError> {
            unimplemented!("not used by the ordered-storage read")
        }
        async fn read_storage_finalized(
            &self,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, agent_chain::ChainError> {
            Ok(if key == self.key.as_slice() {
                self.value.clone()
            } else {
                None
            })
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, agent_chain::ChainError> {
            unimplemented!("not used by the ordered-storage read")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], agent_chain::ChainError> {
            unimplemented!("not used by the ordered-storage read")
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, agent_chain::ChainError> {
            unimplemented!("not used by the ordered-storage read")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), agent_chain::ChainError> {
            unimplemented!("not used by the ordered-storage read")
        }
        fn expected_runtime_version(&self) -> agent_chain::verifier::ExpectedRuntimeVersion {
            unimplemented!("not used by the ordered-storage read")
        }
        fn max_finality_lag(&self) -> u64 {
            unimplemented!("not used by the ordered-storage read")
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            unimplemented!("not used by the ordered-storage read")
        }
    }

    #[tokio::test]
    async fn the_order_is_read_from_the_billing_limits_of_the_lease() {
        let chain = Arc::new(StorageOnlyChain {
            key: billing_limits_storage_key(7),
            value: Some(limits_bytes(1000, 512, 3, 0)),
        });
        let reader = ChainOrderedStorage(chain);
        assert_eq!(reader.ordered_storage_gb(7).await, Ok(Some(3)));
        // Another lease has no terms on this chain yet: no order, no disk, no refusal.
        assert_eq!(reader.ordered_storage_gb(8).await, Ok(None));
    }

    #[test]
    fn the_encoding_in_the_test_is_the_one_the_chain_decoder_reads() {
        let decoded = decode_billing_limits(&limits_bytes(1000, 512, 3, 0)).expect("decode");
        assert_eq!(decoded.storage_gb, 3);
        assert_eq!(decoded.ram_mb, 512);
    }
}
