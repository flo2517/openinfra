//! ADR-033 §2/§3: `CloudHypervisorEngine`, the `VmEngine` implementation
//! that drives Cloud Hypervisor's real local HTTP API over a Unix domain
//! socket -- one `cloud-hypervisor` process per VM, spawned by this
//! Agent, no libvirt and no shared daemon (the ADR's central rejection of
//! libvirt's dependency shape). The exact API paths and JSON request/
//! response schemas below were verified against Cloud Hypervisor's own
//! published OpenAPI spec (`vmm/src/api/openapi/cloud-hypervisor.yaml`,
//! fetched from the `cloud-hypervisor/cloud-hypervisor` `main` branch
//! while writing this module -- `PUT /vm.create` takes a `VmConfig` body
//! and returns 204; `PUT /vm.boot`/`vm.shutdown`/`vm.delete` return 204
//! with no body; `GET /vm.info` returns 200 with a `VmInfo` JSON body
//! whose `state` field is one of `Created`/`Running`/`Shutdown`/`Paused`/
//! `BreakPoint`), not guessed.
//!
//! **What this module cannot verify live, in this sandbox**: there is no
//! real `cloud-hypervisor` binary and no working `/dev/kvm` access here
//! (see `agent-inventory::kvm`'s own doc comment) -- spawning a real
//! process and actually booting a real VM is untested end-to-end. What
//! *is* tested for real: `UnixSocketTransport`'s request/response
//! handling against a genuine Unix-domain-socket HTTP server
//! (`hyperlocal`'s server side standing in for Cloud Hypervisor), and
//! `CloudHypervisorEngine`'s request-building/response-interpretation
//! logic against a `FakeTransport` double -- see this module's tests.
//!
//! **Security baseline (ADR-033 §6, issue #168 point 1)**: every
//! `cloud-hypervisor` process this engine spawns is wrapped with
//! `setpriv` (util-linux -- present on every mainstream Linux
//! distribution this Agent targets, the same "reuse a narrowly-scoped,
//! widely available mechanism" precedent `CommandRunner`'s `tc`
//! invocation and `KvmProbe`'s raw ioctl already set, rather than a
//! bespoke jailer binary or a new large dependency) that drops to a
//! dedicated unprivileged user/group, clears every supplementary group
//! except the one granting `/dev/kvm` access, narrows both the
//! inheritable and bounding Linux capability sets to exactly
//! `CAP_NET_ADMIN`, and sets `no_new_privs` -- see `VmmSecurityPolicy`.
//! `cloud-hypervisor`'s own mandatory seccomp filter (`--seccomp true`)
//! is passed explicitly rather than relied upon as a default, so a future
//! upstream default change can't silently disable it here.
//!
//! **Honest limit on what this proves in this sandbox**: there is no
//! per-VM uid, no real `cloud-hypervisor` binary, and no
//! working `/dev/kvm` access here (see `agent-inventory::kvm`'s own doc
//! comment) -- an actual `setpriv`-wrapped `cloud-hypervisor` process has
//! never been spawned and observed to have the reduced capability set on
//! a real KVM host as part of this change. What *is* real and tested:
//! `setpriv` itself is present in this build environment (verified with
//! `which setpriv`) and `VmmSecurityPolicy::wrap`'s argv-building logic is
//! exercised directly (`security_baseline` tests below) -- the exact
//! flags a real invocation would receive, not a description of intent.
//! Verifying the *effect* (that a spawned process genuinely ends up
//! non-root with only `CAP_NET_ADMIN`) needs a real Linux host with a
//! `setpriv`-capable root Agent process and is tracked as a follow-up
//! (see this PR's description).
//!
//! **Networking (ADR-033 §5 / issue #176 point 1)**: `create()` attaches
//! each VM to a host tap device via `vm::tap::TapBackend`, named in Cloud
//! Hypervisor's `net` device config by the tap's device name (verified
//! against Cloud Hypervisor's own OpenAPI spec's `NetConfig.tap` field --
//! Cloud Hypervisor opens a pre-existing tap given by name, it does not
//! create one). `bandwidth()`/`rate_limit()` below read/enforce against
//! that same tap device, reusing `bandwidth::read_bandwidth_for_interface`
//! and `RateLimiter::apply_to_interface` directly -- see `vm::tap`'s own
//! top doc comment for the full design and honesty discipline (real tap
//! creation needs `CAP_NET_ADMIN` and a real kernel netlink socket,
//! neither available in this sandbox; what's tested for real is this
//! engine's tap-attach/detach/lookup *wiring*, against a `FakeTapBackend`
//! double, exactly like `VmmProcessSpawner`/`VmmTransport` already are).

use crate::rate_limit::RateLimiter;
use crate::{ExecutorError, WorkloadBandwidth};
use async_trait::async_trait;
use hyper::{Body, Client, Method, Request};
use hyperlocal::UnixClientExt;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::Mutex;
use tracing::warn;

use super::tap::TapBackend;
use super::{VmEngine, VmObservation, VmSpec};

const MIB: i64 = 1024 * 1024;

/// Low-level HTTP-over-Unix-socket call, abstracted so
/// `CloudHypervisorEngine`'s request-building/response-interpretation
/// logic is unit-testable against a `FakeTransport` without a real
/// socket or process -- the same seam `CommandRunner`/`KvmProbe`/
/// `ImageFetcher` already use for "this needs something a unit test
/// shouldn't depend on".
#[async_trait]
pub trait VmmTransport: Send + Sync {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), ExecutorError>;
}

/// The real transport: a fresh `hyper` client per call (Cloud
/// Hypervisor's API is low-volume/lifecycle-only, not a hot path --
/// matching `BollardEngine`'s own per-call-cheap `Docker` client usage
/// pattern rather than pooling a long-lived connection this Agent would
/// then have to keep healthy across a VM's whole lifetime) against
/// `socket_path`, built with `hyperlocal` exactly the way `bollard`
/// itself already talks to Docker's own Unix socket.
pub struct UnixSocketTransport {
    socket_path: PathBuf,
}

impl UnixSocketTransport {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }
}

#[async_trait]
impl VmmTransport for UnixSocketTransport {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), ExecutorError> {
        let client: Client<hyperlocal::UnixConnector> = Client::unix();
        // cloud-hypervisor serves its API under /api/v1; the paths the engine names are relative to it.
        let api_path = format!("/api/v1{path}");
        let uri: hyper::Uri = hyperlocal::Uri::new(&self.socket_path, &api_path).into();
        let body_bytes = body.unwrap_or_default();
        let has_body = !body_bytes.is_empty();
        let mut builder = Request::builder().method(method).uri(uri);
        if has_body {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder.body(Body::from(body_bytes)).map_err(|error| {
            ExecutorError::Engine(format!("building cloud-hypervisor API request: {error}"))
        })?;
        let response = tokio::time::timeout(API_TIMEOUT, client.request(request))
            .await
            .map_err(|_| timed_out(&self.socket_path))?
            .map_err(|error| {
                ExecutorError::Engine(format!(
                    "calling cloud-hypervisor API at {}: {error}",
                    self.socket_path.display()
                ))
            })?;
        let status = response.status().as_u16();
        // the VMM's answer is read up to a limit, within the same time limit: a VMM taken over
        // must not be able to fill the Agent's memory with its answer.
        let bytes = tokio::time::timeout(
            API_TIMEOUT,
            read_limited(response.into_body(), API_BODY_LIMIT),
        )
        .await
        .map_err(|_| timed_out(&self.socket_path))??;
        Ok((status, bytes))
    }
}

/// ADR-033 §6: the mandatory VMM security baseline, applied to every
/// spawned `cloud-hypervisor` process -- never optional, never a lighter
/// posture than Docker's own `cap_drop: ["ALL"]` + `no-new-privileges:
/// true` + dedicated-quota baseline. See this module's top doc comment
/// for the mechanism (`setpriv`) and why it was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmmSecurityPolicy {
    /// Resolves via `PATH`, matching `cloud_hypervisor_binary`'s and
    /// `SystemCommandRunner`'s own convention of not hardcoding an
    /// absolute path.
    pub setpriv_binary: PathBuf,
    /// The supplementary group granting `/dev/kvm` access (conventionally
    /// `kvm` on most distributions' udev rules). `wrap` clears every other
    /// supplementary group and adds back only this one -- `/dev/kvm`
    /// access has no Linux-capability equivalent (it's a device-file
    /// permission), so group membership is the actual mechanism, not an
    /// approximation of one.
    pub kvm_group: String,
    /// Explicit, not left to `cloud-hypervisor`'s own default, so a
    /// future upstream default change cannot silently disable it here.
    pub seccomp: bool,
    /// The firmware every VMM boots. cloud-hypervisor v55 refuses to start without
    /// `--firmware` or `--kernel` on its command line, so it is passed here (the VM's own
    /// config still goes in `vm.create`).
    pub firmware: PathBuf,
}

impl Default for VmmSecurityPolicy {
    fn default() -> Self {
        Self {
            setpriv_binary: PathBuf::from("setpriv"),
            kvm_group: "kvm".to_string(),
            seccomp: true,
            firmware: PathBuf::from("/usr/share/cloud-hypervisor/hypervisor-fw"),
        }
    }
}

impl VmmSecurityPolicy {
    /// Builds the full `setpriv`-wrapped command line for `binary
    /// --api-socket api_socket`. Order matters and mirrors `setpriv(1)`'s
    /// own documented precedent for this exact combination:
    /// `--reuid`/`--regid` drop the real/effective/saved uid & gid first;
    /// `--groups` replaces the supplementary group list with exactly
    /// `kvm_group` (nothing else survives; setpriv refuses `--clear-groups`
    /// alongside it, so `--clear-groups` is not passed); `--inh-caps`
    /// *and* `--bounding-set` both narrow to `CAP_NET_ADMIN` (a capability
    /// absent from either set cannot be used, so both must be narrowed,
    /// not just one); `--no-new-privs` matches Docker's own
    /// `no-new-privileges:true` `security_opt` exactly, so a compromised
    /// VMM process can never regain privilege through a setuid binary.
    /// `--seccomp` is passed explicitly (never left to
    /// `cloud-hypervisor`'s own default) per this struct's own doc
    /// comment.
    fn build(
        &self,
        binary: &Path,
        api_socket: &Path,
        owner: (u32, u32),
        vm_args: &[String],
        extra_paths: &[LandlockPath],
    ) -> Result<std::process::Command, ExecutorError> {
        // Landlock confines the VMM to its own folder and the paths it needs. The
        // rules are the whole list of what it may open; there is no unconfined fallback.
        let folder = api_socket.parent().ok_or_else(|| {
            ExecutorError::InvalidRequest(
                "a VM socket has no folder to confine the VMM to".to_string(),
            )
        })?;
        // The access syntax is `access=rw` or `access=r`; the bracketed form is refused by
        // cloud-hypervisor v55 (checked on the runner).
        let mut rules = vec![format!("path={},access=rw", folder.display())];
        for extra in extra_paths {
            let access = if extra.writable { "rw" } else { "r" };
            rules.push(format!("path={},access={access}", extra.path.display()));
        }
        // ADR-079 amendment 1: the VM's own uid and gid (its slot's id), so no other VM's
        // VMM runs as it. Every capability is dropped: the tap is owned by this uid, and
        // the VMM opens it without CAP_NET_ADMIN.
        let mut command = std::process::Command::new(&self.setpriv_binary);
        command
            .arg("--reuid")
            .arg(owner.0.to_string())
            .arg("--regid")
            .arg(owner.1.to_string())
            .arg("--groups")
            .arg(&self.kvm_group)
            .arg("--inh-caps=-all")
            .arg("--bounding-set=-all")
            .arg("--no-new-privs")
            .arg("--")
            .arg(binary)
            .arg("--seccomp")
            .arg(if self.seccomp { "true" } else { "false" })
            .arg("--firmware")
            .arg(&self.firmware)
            .args(vm_args)
            .arg("--landlock")
            .arg("--landlock-rules")
            .args(&rules)
            .arg("--api-socket")
            .arg(api_socket);
        Ok(command)
    }
}

/// hands a folder this Agent created to the VMM account. The folder is opened
/// without following a link, and the owner and mode are set on that descriptor.
fn hand_folder_to_vmm(path: &Path, owner: (u32, u32), mode: u32) -> Result<(), ExecutorError> {
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| ExecutorError::Engine(format!("the folder {} has a NUL", path.display())))?;
    // SAFETY: c_path is a valid NUL-terminated path; the returned descriptor is wrapped below.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(ExecutorError::Engine(format!(
            "opening {} to hand it to the VMM: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: fd is a fresh descriptor this function owns, closed exactly once by File.
    let folder = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd) };
    super::disk::hand_over_fd(&folder, owner.0, owner.1, mode).map_err(|error| {
        ExecutorError::Engine(format!(
            "handing {} to the VMM account: {error}",
            path.display()
        ))
    })
}

/// Spawns (and can kill) the `cloud-hypervisor` subprocess for one VM --
/// abstracted the same way `CommandRunner` abstracts `tc`, so
/// `CloudHypervisorEngine`'s lifecycle logic is testable without actually
/// executing a `cloud-hypervisor` binary this sandbox does not have.
#[async_trait]
pub trait VmmProcessSpawner: Send + Sync {
    /// `extra_paths` are the host paths the VMM may open besides its own folder (its
    /// firmware and devices), granted by Landlock.
    async fn spawn(
        &self,
        binary: &Path,
        api_socket: &Path,
        owner: Option<(u32, u32)>,
        vm_args: &[String],
        extra_paths: &[LandlockPath],
    ) -> Result<Box<dyn VmmProcessHandle>, ExecutorError>;
}

#[async_trait]
pub trait VmmProcessHandle: Send + Sync {
    async fn kill(&mut self) -> Result<(), ExecutorError>;
}

/// The real spawner: `setpriv`-wrapped `cloud-hypervisor --seccomp true
/// --firmware <fw> --api-socket <path>` with the VM's own config on the
/// command line (cloud-hypervisor v55 creates the VM from it at start-up,
/// so no `vm.create` follows; `start` finds the VM running), then polls for the
/// socket file to actually appear before returning, bounded by
/// `SOCKET_READY_TIMEOUT` so a binary-not-found or slow-starting process
/// can't hang `create()` indefinitely (the same bounded-wait discipline
/// `BollardEngine::pull_image` already applies to a slow image pull).
/// `policy` is ADR-033 §6's mandatory security baseline (see
/// `VmmSecurityPolicy` and this module's top doc comment) -- never
/// skippable, only its concrete user/group/binary path are configurable.
pub struct SystemVmmProcessSpawner {
    policy: VmmSecurityPolicy,
}

impl SystemVmmProcessSpawner {
    pub fn new(policy: VmmSecurityPolicy) -> Self {
        Self { policy }
    }
}

impl Default for SystemVmmProcessSpawner {
    fn default() -> Self {
        Self::new(VmmSecurityPolicy::default())
    }
}

/// The oldest cloud-hypervisor this Agent will run. Older releases ignore some of the disk
/// fields this Agent sets (image type, backing files), so an old binary would boot a disk
/// without the checks that the fields ask for.
pub const MINIMUM_CLOUD_HYPERVISOR: (u32, u32) = (55, 0);

/// Reads the version from `cloud-hypervisor --version` output, e.g. "cloud-hypervisor v55.0".
pub fn parse_cloud_hypervisor_version(text: &str) -> Option<(u32, u32)> {
    let version = text
        .split_whitespace()
        .find_map(|word| word.strip_prefix('v'))?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// Refuses a binary older than `MINIMUM_CLOUD_HYPERVISOR`, or one whose version cannot be read.
/// (fail closed): the VMM is confined by Landlock or it does not start. Refused unless the
/// binary lists `--landlock` and the kernel's LSM list includes `landlock`.
pub async fn check_landlock_support(binary: &Path) -> Result<(), ExecutorError> {
    let output = tokio::process::Command::new(binary)
        .arg("--help")
        .output()
        .await
        .map_err(|error| {
            ExecutorError::Engine(format!("running {} --help: {error}", binary.display()))
        })?;
    let help = String::from_utf8_lossy(&output.stdout);
    if !help
        .lines()
        .any(|line| line.trim_start().starts_with("--landlock"))
    {
        return Err(ExecutorError::Engine(format!(
            "the VM backend is refused: {} has no --landlock option, so its VMM cannot be confined",
            binary.display()
        )));
    }
    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if !lsm.split(',').any(|name| name.trim() == "landlock") {
        return Err(ExecutorError::Engine(
            "the VM backend is refused: this kernel does not enable Landlock (its LSM list has no \
             landlock), so the VMM cannot be confined"
                .to_string(),
        ));
    }
    Ok(())
}

pub async fn check_cloud_hypervisor_version(binary: &Path) -> Result<(), ExecutorError> {
    let output = tokio::process::Command::new(binary)
        .arg("--version")
        .output()
        .await
        .map_err(|error| {
            ExecutorError::Engine(format!("running {} --version: {error}", binary.display()))
        })?;
    let text = String::from_utf8_lossy(&output.stdout);
    match parse_cloud_hypervisor_version(&text) {
        Some(version) if version >= MINIMUM_CLOUD_HYPERVISOR => Ok(()),
        Some((major, minor)) => Err(ExecutorError::Engine(format!(
            "cloud-hypervisor v{major}.{minor} is older than v{}.{}: refused",
            MINIMUM_CLOUD_HYPERVISOR.0, MINIMUM_CLOUD_HYPERVISOR.1
        ))),
        None => Err(ExecutorError::Engine(format!(
            "cloud-hypervisor's version cannot be read from {:?}: refused",
            text.trim()
        ))),
    }
}

const SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKET_READY_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[async_trait]
impl VmmProcessSpawner for SystemVmmProcessSpawner {
    async fn spawn(
        &self,
        binary: &Path,
        api_socket: &Path,
        owner: Option<(u32, u32)>,
        vm_args: &[String],
        extra_paths: &[LandlockPath],
    ) -> Result<Box<dyn VmmProcessHandle>, ExecutorError> {
        let owner = owner.ok_or_else(|| {
            ExecutorError::Engine(
                "the VMM needs its own id: the VM id range is not set".to_string(),
            )
        })?;
        if let Some(parent) = api_socket.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|error| {
                ExecutorError::Engine(format!("creating VM sockets dir: {error}"))
            })?;
        }
        // Best-effort: a stale socket file left behind by a previous,
        // uncleanly-terminated cloud-hypervisor process would otherwise
        // make this spawn's own readiness poll below observe a
        // pre-existing (but dead) file and return prematurely.
        let _ = tokio::fs::remove_file(api_socket).await;
        // ADR-033 §6: every cloud-hypervisor process is wrapped by
        // VmmSecurityPolicy::build -- see this module's top doc comment
        // and VmmSecurityPolicy's own doc comment for exactly what this
        // command line drops/narrows.
        let mut command: tokio::process::Command = self
            .policy
            .build(binary, api_socket, owner, vm_args, extra_paths)?
            .into();
        // the umask of the VMM makes its API socket 0600 when cloud-hypervisor creates it, so
        // the socket is never open to another uid, and the Agent needs no chmod by path afterwards
        // (a path can be a link by then).
        // SAFETY: the closure only calls umask(2), which is async-signal-safe, between fork and exec.
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o177);
                Ok(())
            });
        }
        // A recorded VM outlives the Agent process object: a clean stop or a restart of the Agent
        // leaves it running, as a container keeps running. So the child is not killed on drop. A
        // failed start kills its own VMM below (and create's failure path kills the uid's processes).
        // the VMM gets a process group of its own, so a Ctrl-C to a foreground Agent does not end
        // a running VM. It does not protect it from systemd: the default KillMode stops the whole
        // control group, so the operator's unit sets KillMode=process.
        command.process_group(0);
        let mut child = command.spawn().map_err(|error| {
            ExecutorError::Engine(format!(
                "spawning {} (via {}): {error}",
                binary.display(),
                self.policy.setpriv_binary.display()
            ))
        })?;
        let deadline = tokio::time::Instant::now() + SOCKET_READY_TIMEOUT;
        while !api_socket.exists() {
            if tokio::time::Instant::now() >= deadline {
                let _ = child.start_kill();
                return Err(ExecutorError::Engine(format!(
                    "cloud-hypervisor did not create its API socket at {} within {SOCKET_READY_TIMEOUT:?}",
                    api_socket.display()
                )));
            }
            tokio::time::sleep(SOCKET_READY_POLL_INTERVAL).await;
        }
        // ADR-079 amendment 1: the API socket is 0600 (umask above), so only the VM's own uid and
        // root can open it. The folder is 0700 too, so no other VM can reach the path at all.
        Ok(Box::new(SystemVmmProcessHandle { child: Some(child) }))
    }
}

struct SystemVmmProcessHandle {
    child: Option<tokio::process::Child>,
}

#[async_trait]
impl VmmProcessHandle for SystemVmmProcessHandle {
    async fn kill(&mut self) -> Result<(), ExecutorError> {
        if let Some(mut child) = self.child.take() {
            child.kill().await.map_err(|error| {
                ExecutorError::Engine(format!("killing cloud-hypervisor process: {error}"))
            })?;
        }
        Ok(())
    }
}

type TransportFactory = Arc<dyn Fn(PathBuf) -> Arc<dyn VmmTransport> + Send + Sync>;

/// A VM's tap device name plus the moment it was attached -- the latter
/// stands in for `bandwidth()`'s counter-window start (`bandwidth.rs`'s
/// `WorkloadBandwidth::window_started_at`). The Docker path reads this
/// from the container's own `started_at` timestamp (via bollard inspect);
/// there is no equivalent single source of truth for a VM's tap device,
/// but since this Agent creates the tap fresh per VM and its counters
/// start at zero, the attach time is the direct analog.
#[derive(Debug, Clone)]
struct TapAttachment {
    name: String,
    attached_at: SystemTime,
}

/// ADR-079 amendment 1: the subnet the VMs' /30s come from, and the command runner for the
/// guards. `None` means the engine gives VMs no network of their own (tests only).
#[derive(Clone)]
pub struct VmNetwork {
    pub subnet: super::network::VmSubnet,
    pub runner: Arc<dyn crate::rate_limit::CommandRunner>,
    /// ADR-079 amendment 1: the ids slot N's VM runs as.
    pub ids: super::ids::IdRange,
}

/// A host path the VMM may open besides its own folder, and whether it may write it.
#[derive(Debug, Clone)]
pub struct LandlockPath {
    pub path: PathBuf,
    pub writable: bool,
}

/// What a VM's guest network needs on the host, recorded so a failed start or a remove can undo it.
#[derive(Debug, Clone)]
pub struct GuestPlan {
    pub slot: u32,
    pub seed: PathBuf,
    pub guard: PathBuf,
    pub slot_file: PathBuf,
}

pub struct CloudHypervisorEngine {
    binary: PathBuf,
    sockets_dir: PathBuf,
    firmware_path: PathBuf,
    network: Option<VmNetwork>,
    spawner: Arc<dyn VmmProcessSpawner>,
    transport_factory: TransportFactory,
    /// Handle string (the VM's API-socket path, doubling as
    /// `WorkloadRecord.vm_handle` -- see ADR-033 §6) -> the spawned
    /// process, so `remove()` can actually kill it. `create()`'s only
    /// mutation of this map; `remove()`'s only removal.
    processes: Mutex<HashMap<String, Box<dyn VmmProcessHandle>>>,
    /// ADR-033 §5: handle -> this VM's tap device attachment, so
    /// `bandwidth()`/`rate_limit()`/`remove()` can find the interface
    /// `create()` attached without re-deriving it. `create()`'s only
    /// mutation, `remove()`'s only removal -- the same lifecycle
    /// `processes` above already has.
    taps: Mutex<HashMap<String, TapAttachment>>,
    tap_backend: Arc<dyn TapBackend>,
    rate_limiter: RateLimiter,
    /// Root sysfs is read under for `bandwidth()`'s tap counter reads --
    /// `/` in production, overridable in tests so they never need a real
    /// `/sys/class/net` entry. Mirrors `BollardEngine`'s own hardcoded
    /// `Path::new("/")` for the Docker path; a field here (not a
    /// constant) only because this engine's tests need to override it.
    sys_root: PathBuf,
    /// the VMM writes the guest's serial console to a file only when the operator turns it on
    /// (the Agent-path proof does). Off, the console is discarded, so a guest cannot fill the disk.
    serial_log: bool,
}

impl CloudHypervisorEngine {
    /// `security_policy` is ADR-033 §6's mandatory VMM security baseline
    /// (see `VmmSecurityPolicy`) -- there is no variant of `connect` that
    /// skips it; a caller who wants the defaults passes
    /// `VmmSecurityPolicy::default()` explicitly, matching Docker's own
    /// non-optional `cap_drop: ["ALL"]`/`no-new-privileges:true` baseline.
    pub fn connect(
        binary: PathBuf,
        sockets_dir: PathBuf,
        firmware_path: PathBuf,
        security_policy: VmmSecurityPolicy,
        network: Option<VmNetwork>,
    ) -> Result<Self, ExecutorError> {
        Ok(Self::with_parts(
            binary,
            sockets_dir,
            firmware_path,
            network,
            Arc::new(SystemVmmProcessSpawner::new(security_policy)),
            Arc::new(|socket_path: PathBuf| -> Arc<dyn VmmTransport> {
                Arc::new(UnixSocketTransport::new(socket_path))
            }),
            Arc::new(super::tap::SystemTapBackend::new(Arc::new(
                crate::rate_limit::SystemCommandRunner,
            ))),
            RateLimiter::new(Arc::new(crate::rate_limit::SystemCommandRunner)),
            PathBuf::from("/"),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn with_parts(
        binary: PathBuf,
        sockets_dir: PathBuf,
        firmware_path: PathBuf,
        network: Option<VmNetwork>,
        spawner: Arc<dyn VmmProcessSpawner>,
        transport_factory: TransportFactory,
        tap_backend: Arc<dyn TapBackend>,
        rate_limiter: RateLimiter,
        sys_root: PathBuf,
    ) -> Self {
        Self {
            binary,
            sockets_dir,
            firmware_path,
            network,
            spawner,
            transport_factory,
            processes: Mutex::new(HashMap::new()),
            taps: Mutex::new(HashMap::new()),
            tap_backend,
            rate_limiter,
            sys_root,
            serial_log: false,
        }
    }

    /// Writes the guest's serial output to `api.serial.log` in its folder: an operator's
    /// debug setting, not on by default, because the file has no size limit.
    pub fn with_serial_log(mut self, on: bool) -> Self {
        self.serial_log = on;
        self
    }

    /// WK10: the handle the engine hands out is the VM's key (`oinfra` and eight hex digits),
    /// never a host path. The API socket is found from it here.
    fn socket_for_handle(&self, handle: &str) -> Result<PathBuf, ExecutorError> {
        if !is_vm_key(handle) {
            return Err(ExecutorError::NotFound(handle.to_string()));
        }
        Ok(self.sockets_dir.join(handle).join(API_SOCKET_FILE))
    }

    /// A socket folder no other test shares, so one test's VM copies never collide with
    /// another's (a copy is created new, and a leftover is refused).
    #[cfg(test)]
    fn fresh_test_sockets_dir() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "openinfra-vm-sockets-{}-{index}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[cfg(test)]
    fn for_test(spawner: Arc<dyn VmmProcessSpawner>, transport_factory: TransportFactory) -> Self {
        Self::for_test_full(
            spawner,
            transport_factory,
            Arc::new(tests::FakeTapBackend::default()),
            Arc::new(tests::FakeCommandRunner::default()),
            std::env::temp_dir(),
        )
    }

    /// The fully-parameterized test constructor -- used directly by this
    /// module's own tap/bandwidth/rate-limit tests; `for_test` above is
    /// just this with always-succeeding fakes plumbed in, for the
    /// existing create/start/stop/inspect/remove tests that don't care
    /// about networking at all.
    #[cfg(test)]
    fn for_test_full(
        spawner: Arc<dyn VmmProcessSpawner>,
        transport_factory: TransportFactory,
        tap_backend: Arc<dyn TapBackend>,
        command_runner: Arc<dyn crate::rate_limit::CommandRunner>,
        sys_root: PathBuf,
    ) -> Self {
        Self::with_parts(
            PathBuf::from("cloud-hypervisor"),
            Self::fresh_test_sockets_dir(),
            PathBuf::from("/usr/share/cloud-hypervisor/CLOUDHV.fd"),
            None,
            spawner,
            transport_factory,
            tap_backend,
            RateLimiter::new(command_runner),
            sys_root,
        )
    }

    /// Each VM has its own folder under the sockets root: its socket, copy, seed, slot
    /// and guard files all sit there, and the VMM is confined to it by Landlock.
    ///
    /// The folder and the slot record are keyed by the VM's tap name (`oinfra` plus eight hex
    /// digits), not by the workload id: a Unix socket path is limited to 108 bytes, and a
    /// workload id is a UUID.
    fn socket_path(&self, name: &str) -> PathBuf {
        self.sockets_dir.join(vm_key(name)).join(API_SOCKET_FILE)
    }

    /// ADR-079 amendment 1: the uid and gid of the VM in `slot`, or none without a network
    /// (only tests run without one, and they run no VMM).
    fn owner_for(&self, slot: Option<u32>) -> Result<Option<(u32, u32)>, ExecutorError> {
        match (&self.network, slot) {
            (Some(network), Some(slot)) => network.ids.owner_for_slot(slot).map(Some),
            _ => Ok(None),
        }
    }

    /// `create()`'s body, split out only so `create()` itself can wrap it
    /// in one shared tap-cleanup-on-failure block (see `create()`'s doc
    /// comment) instead of repeating that cleanup at every one of this
    /// method's several fallible steps.
    /// ADR-079 amendment 1: the VM's /30 and slot, its tap address, its guard tables and
    /// its seed. Everything here is undone by `teardown_guest`.
    /// ADR-079 amendment 1: takes the lowest free slot and records it in the VM's slot file,
    /// before anything else of the VM exists, because the slot decides the VM's uid and gid.
    async fn reserve_slot(
        &self,
        network: &VmNetwork,
        spec: &VmSpec,
        socket_path: &Path,
    ) -> Result<u32, ExecutorError> {
        let folder = socket_path.parent().unwrap_or(Path::new("/"));
        let root = folder.parent().unwrap_or(Path::new("/"));
        let key = vm_key(&spec.name);
        let slot_path = super::network::slot_file(root, &key);
        let name_path = name_file(root, &key);
        // the key is 32 bits of a hash, and a workload id is the tenant's choice, so another
        // name can hash to a key a live VM holds. That VM's records are not ours to remove.
        // a name or slot record that cannot be read is not a record that is absent: the create
        // stops, and nothing held by the key is touched.
        match std::fs::read_to_string(&name_path) {
            Ok(held_by) if held_by != spec.name => {
                return Err(ExecutorError::InvalidRequest(format!(
                    "the VM key {key} is held by another workload; the create is refused"
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ExecutorError::Engine(format!(
                    "cannot read the name of VM key {key}: {error}"
                )))
            }
        }
        // a record of this same name is an earlier create that did not finish (an Agent killed
        // between spawn and record). Its VMM may still run as the slot's uid, so as remove() does, the
        // processes of that uid are stopped and the tap detached before the slot is given out again.
        match std::fs::read_to_string(&slot_path) {
            Ok(text) => {
                let old_slot = text.trim().parse::<u32>().map_err(|error| {
                    ExecutorError::Engine(format!(
                        "the slot record of VM key {key} is not a number: {error}"
                    ))
                })?;
                if let Some((uid, _)) = self.owner_for(Some(old_slot))? {
                    kill_processes_of_uid(uid).await?;
                }
                if let Err(error) = self.tap_backend.detach(&key) {
                    warn!(%key, %error, "failed to detach the tap of an earlier create of this VM");
                }
                // the old slot is freed here, so its guard tables go with it.
                self.delete_guard_tables(old_slot, &key);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ExecutorError::Engine(format!(
                    "cannot read the slot record of VM key {key}: {error}"
                )))
            }
        }
        // A slot or name file a crashed create left for this same name holds nothing the VM uses.
        // the name goes before the slot, so no state has a slot with no name left by this path.
        let _ = std::fs::remove_file(&name_path);
        let _ = std::fs::remove_file(&slot_path);
        let slot = super::network::lowest_free_slot(root, network.subnet.slot_capacity())?;
        // (uid): a VM left on disk by an Agent with other settings may still run under this
        // slot's uid, whose state folder this Agent does not know. Nothing of this create is written
        // and nothing is touched: the create is refused until that process is gone.
        if let Some((uid, _)) = self.owner_for(Some(slot))? {
            let running = processes_running_as(uid);
            if !running.is_empty() {
                return Err(ExecutorError::Engine(format!(
                    "uid {uid} of slot {slot} still runs processes {running:?} that are not known to this Agent; the create is refused"
                )));
            }
        }
        use std::io::Write as _;
        // synced, so a power cut leaves a whole record or none.
        let recorded = super::disk::create_new_no_follow(&slot_path).and_then(|mut file| {
            file.write_all(slot.to_string().as_bytes())?;
            file.sync_all()
        });
        if let Err(error) = recorded {
            let _ = std::fs::remove_file(&slot_path);
            return Err(ExecutorError::Engine(format!(
                "recording the VM slot: {error}"
            )));
        }
        let named = super::disk::create_new_no_follow(&name_path).and_then(|mut file| {
            file.write_all(spec.name.as_bytes())?;
            file.sync_all()
        });
        if let Err(error) = named {
            let _ = std::fs::remove_file(&slot_path);
            return Err(ExecutorError::Engine(format!(
                "recording the VM's name: {error}"
            )));
        }
        Ok(slot)
    }

    /// ADR-079 amendment 1: the VM's /30 and slot, its tap address, its guard tables and
    /// its seed. Everything here is undone by `teardown_guest`.
    async fn prepare_guest(
        &self,
        network: &VmNetwork,
        spec: &VmSpec,
        socket_path: &Path,
        tap_name: &str,
        slot: u32,
        owner: Option<(u32, u32)>,
    ) -> Result<GuestPlan, ExecutorError> {
        let folder = socket_path.parent().unwrap_or(Path::new("/"));
        let root = folder.parent().unwrap_or(Path::new("/"));
        let slot_path = super::network::slot_file(root, &vm_key(&spec.name));
        let addresses = network.subnet.addresses_for(slot)?;
        self.tap_backend.assign(
            tap_name,
            &format!("{}/{}", addresses.gateway, addresses.prefix),
        )?;
        let guard = guard_file(socket_path);
        let script = super::firewall::guard_script(slot, tap_name, addresses.guest);
        super::firewall::load_guard(network.runner.as_ref(), &guard, &script)?;
        let seed = socket_path.with_extension("seed.iso");
        let _ = std::fs::remove_file(&seed);
        let guest_network = super::seed::GuestNetwork {
            address: addresses.guest,
            prefix: addresses.prefix,
            gateway: addresses.gateway,
            dns: Vec::new(),
        };
        let files = super::seed::network_seed_files(&spec.name, &guest_network)
            .map_err(ExecutorError::InvalidRequest)?;
        let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(n, c)| (*n, c.as_slice())).collect();
        super::seed::write_seed_for(&seed, &borrowed, owner)
            .map_err(|error| ExecutorError::Engine(format!("writing the guest seed: {error}")))?;
        Ok(GuestPlan {
            slot,
            seed,
            guard,
            slot_file: slot_path,
        })
    }

    /// Undoes `prepare_guest` for a VM: its guard tables, its seed, its guard file, its slot
    /// record, and then its folder if nothing else is left in it. Best effort, idempotent.
    /// ADR-079 amendment 1: the slot record goes last and only once the folder is gone, so a
    /// slot, and with it a uid, is never reused while its old VM's files remain.
    /// deletes the guard tables of `slot`. A table already gone is the idempotent case.
    /// Used when a slot is freed, so no table of a freed slot outlives its VM.
    fn delete_guard_tables(&self, slot: u32, label: &str) {
        let Some(network) = &self.network else {
            return;
        };
        let (filter, nat) = super::firewall::guard_tables(slot);
        let deletes = [
            vec![
                "delete".to_string(),
                "table".to_string(),
                "inet".to_string(),
                filter,
            ],
            vec![
                "delete".to_string(),
                "table".to_string(),
                "ip".to_string(),
                nat,
            ],
        ];
        for args in &deletes {
            match network.runner.run("nft", args) {
                Ok(output) if output.status.success() => {}
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if !stderr.contains("No such file") {
                        warn!(%label, %stderr, "failed to delete a VM guard table");
                    }
                }
                Err(error) => warn!(%label, %error, "failed to run nft for a VM guard"),
            }
        }
    }

    async fn teardown_guest(&self, socket_path: &Path) {
        let folder = socket_path.parent().unwrap_or(Path::new("/"));
        let root = folder.parent().unwrap_or(Path::new("/"));
        let name = folder
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        let slot_path = super::network::slot_file(root, &name);
        // a slot record the disk cannot answer for is not an absent one. Its guard tables
        // cannot be named, and the record itself is kept below, so the slot is not given out again.
        let slot_kept = match std::fs::read_to_string(&slot_path) {
            Ok(text) => {
                if let Ok(slot) = text.trim().parse::<u32>() {
                    self.delete_guard_tables(slot, &name);
                }
                false
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                warn!(%name, %error, "cannot read the slot record; it is kept, and its guard tables stay");
                true
            }
        };
        for path in [
            socket_path.to_path_buf(),
            // cloud-hypervisor's lock on its API socket; a killed VMM does not remove it.
            PathBuf::from(format!("{}.lock", socket_path.display())),
            guard_file(socket_path),
            socket_path.with_extension("seed.iso"),
            socket_path.with_extension("serial.log"),
            disk_copy_path(socket_path),
        ] {
            let _ = std::fs::remove_file(path);
        }
        match std::fs::remove_dir_all(folder) {
            Ok(()) => {
                let _ = std::fs::remove_file(resources_file(root, &name));
                let _ = std::fs::remove_file(name_file(root, &name));
                if !slot_kept {
                    let _ = std::fs::remove_file(&slot_path);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let _ = std::fs::remove_file(resources_file(root, &name));
                let _ = std::fs::remove_file(name_file(root, &name));
                if !slot_kept {
                    let _ = std::fs::remove_file(&slot_path);
                }
            }
            Err(error) => warn!(
                %name,
                %error,
                "the VM folder is not empty, so its slot and uid are kept until it is removed"
            ),
        }
    }

    async fn create_after_tap(
        &self,
        spec: &VmSpec,
        socket_path: &Path,
        tap_name: &str,
        slot: Option<u32>,
        owner: Option<(u32, u32)>,
    ) -> Result<String, ExecutorError> {
        // Each VM writes its own copy of the image. The cached image is
        // shared by every VM that boots it, so a guest that wrote to it
        // would change the image another tenant boots.
        // the header is checked before anything is copied or booted.
        super::disk::qcow2_virtual_size(&spec.image_path)?;
        let disk_path = disk_copy_path(socket_path);
        // the sockets folder is made here, before the copy, so a fresh host works.
        if let Some(folder) = socket_path.parent() {
            tokio::fs::create_dir_all(folder).await.map_err(|error| {
                ExecutorError::Engine(format!("creating VM sockets dir: {error}"))
            })?;
        }
        // the folder is the VMM's to write its sockets in, so it goes to the VMM account.
        // ADR-079 amendment 1: the folder is the VM's own, 0700, owned by its uid.
        if let (Some(owner), Some(folder)) = (owner, socket_path.parent()) {
            hand_folder_to_vmm(folder, owner, 0o700)?;
        }
        // the copy must fit the free space. A qcow2 copy never grows past the
        // virtual size, which is already bounded above.
        let needed = std::fs::metadata(&spec.image_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        let folder = socket_path.parent().unwrap_or(Path::new("/"));
        let free = super::image::free_bytes(folder).map_err(|error| {
            ExecutorError::Engine(format!("checking free disk for VM {}: {error}", spec.name))
        })?;
        super::image::check_space(&spec.name, free, needed)?;
        // no handle was recorded for this VM, so no VMM owns a copy or a socket
        // left at its paths. A leftover from an Agent that stopped between the copy
        // and the record would block this VM for good, so it is removed first.
        remove_disk_copy(socket_path);
        let _ = std::fs::remove_file(socket_path);
        // The copy is new; a planted link is never followed (remove_file took it out).
        let copy_source = spec.image_path.clone();
        let copy_target = disk_path.clone();
        // the copy is handed to the VMM account through its descriptor, before
        // any byte is written, so no path is ever changed after it is opened.
        tokio::task::spawn_blocking(move || {
            super::disk::copy_new_for(&copy_source, &copy_target, owner, 0o600)
        })
        .await
        .map_err(|error| ExecutorError::Engine(format!("copy task failed: {error}")))?
        .map_err(|error| {
            ExecutorError::Engine(format!("copying the VM image for {}: {error}", spec.name))
        })?;
        let guest = match (&self.network, slot) {
            (Some(network), Some(slot)) => Some(
                self.prepare_guest(network, spec, socket_path, tap_name, slot, owner)
                    .await?,
            ),
            _ => None,
        };
        // The firmware is shared by every VM, so it is read-only to each VMM.
        let firmware = if spec.firmware_path.as_os_str().is_empty() {
            self.firmware_path.clone()
        } else {
            spec.firmware_path.clone()
        };
        let extra_paths = vec![
            LandlockPath {
                path: firmware,
                writable: false,
            },
            LandlockPath {
                path: PathBuf::from("/dev/kvm"),
                writable: true,
            },
            LandlockPath {
                path: PathBuf::from("/dev/net/tun"),
                writable: true,
            },
        ];
        // The VM's config goes on the command line. cloud-hypervisor v55 creates the VM at
        // start-up when it is given --firmware, and then refuses a vm.create with "VM is
        // already created", so the config cannot follow over the API. The VM boots as its
        // process starts, and `start` finds it running.
        let memory_bytes = spec.memory_mb.checked_mul(MIB).ok_or_else(|| {
            ExecutorError::InvalidRequest("VM memory limit overflows bytes".to_string())
        })?;
        let serial_log = socket_path.with_extension("serial.log");
        let mut vm_args = vec![
            "--cpus".to_string(),
            format!("boot={0},max={0}", spec.vcpus),
            "--memory".to_string(),
            format!("size={memory_bytes}"),
            "--disk".to_string(),
            format!(
                "path={},readonly=off,image_type=qcow2,backing_files=off",
                disk_path.display()
            ),
        ];
        if let Some(plan) = &guest {
            vm_args.extend([
                "--disk".to_string(),
                format!(
                    "path={},readonly=on,image_type=raw,backing_files=off",
                    plan.seed.display()
                ),
            ]);
        }
        vm_args.extend([
            "--net".to_string(),
            format!("tap={tap_name}"),
            "--serial".to_string(),
            if self.serial_log {
                format!("file={}", serial_log.display())
            } else {
                "off".to_string()
            },
            "--console".to_string(),
            "off".to_string(),
        ]);
        let process = self
            .spawner
            .spawn(&self.binary, socket_path, owner, &vm_args, &extra_paths)
            .await?;
        let handle = vm_handle_of(socket_path);
        self.taps.lock().await.insert(
            handle.clone(),
            TapAttachment {
                name: tap_name.to_string(),
                attached_at: SystemTime::now(),
            },
        );
        self.processes.lock().await.insert(handle.clone(), process);
        Ok(handle)
    }

    /// Looks up the tap device `create()` attached for `handle`, for
    /// `bandwidth()`/`rate_limit()` -- an unknown handle is a clear error
    /// rather than a panic or a silently-wrong default interface, the
    /// same "fail closed on an unrecognized handle" posture `inspect`/
    /// `remove` already have via their own transport/HTTP-status checks.
    async fn tap_for_handle(&self, handle: &str) -> Result<TapAttachment, ExecutorError> {
        if let Some(attachment) = self.taps.lock().await.get(handle).cloned() {
            return Ok(attachment);
        }
        // after an Agent restart the map is empty, but the VM's tap is named by its key, which
        // is the handle. A key that is not a VM key has no tap.
        if is_vm_key(handle) {
            return Ok(TapAttachment {
                name: handle.to_string(),
                attached_at: SystemTime::now(),
            });
        }
        Err(ExecutorError::Engine(format!(
            "no tap device recorded for VM handle {handle}"
        )))
    }
}

/// A failed API request on a socket nothing listens on means the VM is
/// gone; any other failure is reported as it is.
fn unreachable_vmm(handle: &str, error: ExecutorError) -> ExecutorError {
    use std::io::ErrorKind;
    match std::os::unix::net::UnixStream::connect(handle) {
        Err(connect)
            if matches!(
                connect.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            ExecutorError::NotFound(handle.to_string())
        }
        _ => error,
    }
}

/// the most an API answer may be. Every answer the engine reads is a few hundred bytes.
const API_BODY_LIMIT: usize = 1024 * 1024;

/// reads a response body of at most `limit` bytes.
async fn read_limited(mut body: hyper::Body, limit: usize) -> Result<Vec<u8>, ExecutorError> {
    use hyper::body::HttpBody as _;
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|error| {
            ExecutorError::Engine(format!("reading cloud-hypervisor API response: {error}"))
        })?;
        if bytes.len() + chunk.len() > limit {
            return Err(ExecutorError::Engine(format!(
                "cloud-hypervisor API response is larger than {limit} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// how long the VMM may take to answer one API request before it is treated as hung.
const API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn timed_out(socket_path: &Path) -> ExecutorError {
    ExecutorError::Engine(format!(
        "cloud-hypervisor API at {} did not answer within {}s",
        socket_path.display(),
        API_TIMEOUT.as_secs()
    ))
}

/// The API socket's file name inside a VM's folder.
pub(crate) const API_SOCKET_FILE: &str = "api.sock";

/// The name a VM's folder and slot record go by: its tap name. Short enough for the 108-byte
/// limit on a Unix socket path, and unique per workload.
pub(crate) fn vm_key(name: &str) -> String {
    super::tap::tap_device_name(name)
}

/// the processes that run as `uid`, the VM's own uid. A zombie is not running.
fn processes_running_as(uid: u32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid: i32 = entry.file_name().to_str()?.parse().ok()?;
            let status = std::fs::read_to_string(entry.path().join("status")).ok()?;
            let mut owner = None;
            let mut zombie = false;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    owner = rest.split_whitespace().next()?.parse::<u32>().ok();
                }
                if let Some(rest) = line.strip_prefix("State:") {
                    zombie = rest.trim_start().starts_with('Z');
                }
            }
            (owner == Some(uid) && !zombie).then_some(pid)
        })
        .collect()
}

/// SIGKILLs every process of `uid` and waits until none is left. One that will not go is an
/// error: the caller then keeps the slot record, so the uid is not handed to another VM.
async fn kill_processes_of_uid(uid: u32) -> Result<(), ExecutorError> {
    for _ in 0..50 {
        let pids = processes_running_as(uid);
        if pids.is_empty() {
            return Ok(());
        }
        for pid in pids {
            // SAFETY: kill(2) with a pid read from /proc and SIGKILL; it touches no memory.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let left = processes_running_as(uid);
    if left.is_empty() {
        Ok(())
    } else {
        Err(ExecutorError::Engine(format!(
            "processes {left:?} still run as uid {uid} after SIGKILL; the slot is kept"
        )))
    }
}

/// WK10: whether `handle` has the shape of a VM key: `oinfra` and eight lowercase hex digits.
pub(crate) fn is_vm_key(handle: &str) -> bool {
    handle.len() == 14
        && handle.starts_with(crate::isolation::BRIDGE_PREFIX)
        && handle[6..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// the guard script of a VM, in the sockets root rather than the VM's folder: the VMM writes
/// its folder, and the root `nft` reads this file.
fn guard_file(socket_path: &Path) -> PathBuf {
    let folder = socket_path.parent().unwrap_or(Path::new("/"));
    let root = folder.parent().unwrap_or(Path::new("/"));
    let key = folder
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    root.join(format!("{key}.guard.nft"))
}

/// the file that names the workload a VM key belongs to, in the sockets root.
pub(crate) fn name_file(root: &Path, key: &str) -> PathBuf {
    root.join(format!("{key}.name"))
}

/// The file with the sizes a VM is billed for (ADR-078 Amendment 3). It goes with the name.
pub(crate) fn resources_file(root: &Path, key: &str) -> PathBuf {
    root.join(format!("{key}.resources"))
}

/// WK10: the handle of a VM is its folder's name, its key.
fn vm_handle_of(socket_path: &Path) -> String {
    socket_path
        .parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// The VM's own copy of its image, beside its API socket (`<name>.sock`
/// becomes `<name>.disk.qcow2`).
fn disk_copy_path(socket_path: &Path) -> PathBuf {
    socket_path.with_extension("disk.qcow2")
}

/// Removes the VM's image copy. A copy that is already gone is not an error.
fn remove_disk_copy(socket_path: &Path) {
    let path = disk_copy_path(socket_path);
    if let Err(error) = std::fs::remove_file(&path) {
        if error.kind() != std::io::ErrorKind::NotFound {
            warn!(path = %path.display(), %error, "failed to remove the VM's image copy");
        }
    }
}

#[async_trait]
impl VmEngine for CloudHypervisorEngine {
    async fn create(&self, spec: &VmSpec) -> Result<String, ExecutorError> {
        let socket_path = self.socket_path(&spec.name);
        // ADR-033 §5: the tap device must exist before vm.create's `net`
        // config below can reference it by name -- Cloud Hypervisor opens
        // a pre-existing tap given by name, it does not create one (see
        // this module's top doc comment and `vm::tap`'s). Attached before
        // spawning the process: creation order relative to the VMM
        // process doesn't matter (only "before vm.create is called"
        // does), but attaching first means a spawn failure's cleanup path
        // below is the only cleanup path this method needs, not two.
        let tap_name = super::tap::tap_device_name(&spec.name);
        // ADR-079 amendment 1: the slot comes first. It decides the VM's uid, and the tap is
        // owned by that uid, so the tap is attached with it.
        // the isolation table is checked before a VM starts, as a container's rules are at its
        // start. Without the table the VM is not started.
        if let Some(network) = &self.network {
            // This VM's own table holds its rule: without it the VM is not started.
            super::firewall::check_isolation_loaded(network.runner.as_ref(), network.ids)?;
        }
        let slot = match &self.network {
            Some(network) => Some(self.reserve_slot(network, spec, &socket_path).await?),
            None => None,
        };
        let owner = match self.owner_for(slot) {
            Ok(owner) => owner,
            Err(error) => {
                self.teardown_guest(&socket_path).await;
                return Err(error);
            }
        };
        let attached = self.tap_backend.attach(&tap_name, owner);
        if let Err(error) = attached {
            self.teardown_guest(&socket_path).await;
            return Err(error);
        }
        let result = self
            .create_after_tap(spec, &socket_path, &tap_name, slot, owner)
            .await;
        if result.is_err() {
            // the VMM may have started before the failure. Its processes stop first; if one
            // will not stop, the tap, the slot and the folder are all kept.
            if let Some((uid, _)) = owner {
                if let Err(error) = kill_processes_of_uid(uid).await {
                    warn!(%tap_name, %error, "a failed VM create keeps its slot: its processes would not stop");
                    return result;
                }
            }
            if let Err(cleanup_error) = self.tap_backend.detach(&tap_name) {
                warn!(%tap_name, %cleanup_error, "failed to remove tap device after a failed VM create");
            }
            self.teardown_guest(&socket_path).await;
            remove_disk_copy(&socket_path);
        }
        result
    }

    async fn start(&self, handle: &str) -> Result<(), ExecutorError> {
        let socket = self.socket_for_handle(handle)?;
        let transport = (self.transport_factory)(socket.clone());
        // The VM boots as its process starts (see `create_after_tap`), so it may be running already.
        let (info_status, info) = transport.request(Method::GET, "/vm.info", None).await?;
        if info_status == 200 {
            let running = serde_json::from_slice::<serde_json::Value>(&info)
                .ok()
                .and_then(|value| {
                    value
                        .get("state")
                        .and_then(|state| state.as_str())
                        .map(str::to_string)
                })
                .is_some_and(|state| state == "Running");
            if running {
                return Ok(());
            }
        }
        let (status, response) = transport.request(Method::PUT, "/vm.boot", None).await?;
        if status != 204 {
            return Err(ExecutorError::Engine(format!(
                "cloud-hypervisor vm.boot returned HTTP {status}: {}",
                String::from_utf8_lossy(&response)
            )));
        }
        Ok(())
    }

    async fn stop(&self, handle: &str) -> Result<(), ExecutorError> {
        let socket = self.socket_for_handle(handle)?;
        let transport = (self.transport_factory)(socket.clone());
        let (status, response) = transport
            .request(Method::PUT, "/vm.shutdown", None)
            .await
            .map_err(|error| unreachable_vmm(&socket.to_string_lossy(), error))?;
        if status != 204 {
            return Err(ExecutorError::Engine(format!(
                "cloud-hypervisor vm.shutdown returned HTTP {status}: {}",
                String::from_utf8_lossy(&response)
            )));
        }
        Ok(())
    }

    async fn inspect(&self, handle: &str) -> Result<VmObservation, ExecutorError> {
        let socket = self.socket_for_handle(handle)?;
        let transport = (self.transport_factory)(socket.clone());
        let (status, response) = transport
            .request(Method::GET, "/vm.info", None)
            .await
            .map_err(|error| unreachable_vmm(&socket.to_string_lossy(), error))?;
        if status != 200 {
            return Err(ExecutorError::Engine(format!(
                "cloud-hypervisor vm.info returned HTTP {status}"
            )));
        }
        let info: serde_json::Value = serde_json::from_slice(&response).map_err(|error| {
            ExecutorError::Engine(format!(
                "parsing cloud-hypervisor vm.info response: {error}"
            ))
        })?;
        let state = info
            .get("state")
            .and_then(|value| value.as_str())
            .ok_or_else(|| {
                ExecutorError::Engine("cloud-hypervisor vm.info response missing state".to_string())
            })?;
        Ok(VmObservation {
            running: state == "Running",
            status: state.to_ascii_lowercase(),
        })
    }

    async fn kill(&self, handle: &str) -> Result<(), ExecutorError> {
        self.socket_for_handle(handle)?;
        if let Some(process) = self.processes.lock().await.get_mut(handle) {
            process.kill().await?;
        }
        // VH22b: the slot record is the only way to find this VM's processes once the Agent has
        // restarted. Without it, nothing is known to be killed, so a missing or unreadable record is
        // an error and not a stop that did not happen.
        if self.network.is_some() {
            let text = std::fs::read_to_string(super::network::slot_file(&self.sockets_dir, handle))
                .map_err(|error| {
                    ExecutorError::Engine(format!(
                        "cannot read the slot of VM {handle}, so its processes cannot be found: {error}"
                    ))
                })?;
            let slot = text.trim().parse::<u32>().map_err(|error| {
                ExecutorError::Engine(format!("the slot of VM {handle} is not a number: {error}"))
            })?;
            if let Some((uid, _)) = self.owner_for(Some(slot))? {
                kill_processes_of_uid(uid).await?;
            }
        }
        Ok(())
    }

    async fn remove(&self, handle: &str) -> Result<(), ExecutorError> {
        let socket = self.socket_for_handle(handle)?;
        let transport = (self.transport_factory)(socket.clone());
        // vm.delete is asked, but the VMM is then killed whatever it answers (a VMM that
        // hangs or answers an error would otherwise hold the slot and the lease for ever).
        match transport.request(Method::PUT, "/vm.delete", None).await {
            Ok((204 | 404, _)) => {}
            Ok((status, response)) => warn!(
                %handle,
                status,
                body = %String::from_utf8_lossy(&response),
                "vm.delete failed; the VMM is killed instead"
            ),
            Err(error) => {
                warn!(%handle, %error, "vm.delete did not complete; the VMM is killed instead")
            }
        }
        if let Some(mut process) = self.processes.lock().await.remove(handle) {
            if let Err(error) = process.kill().await {
                warn!(%handle, %error, "failed to kill cloud-hypervisor process after vm.delete");
            }
        }
        // a restarted Agent has no record of the VMM it started, and a VMM can outlive the
        // Agent or its record. The slot's uid is exclusive to the slot, so every process running
        // as it is this VM's: stop them all before the slot, and so the uid, is given back.
        // Low (engine.remove): a missing or unreadable slot record is an error while the VM's name is
        // still there, since its processes then cannot be found. Nothing is removed in that case.
        if self.network.is_some() {
            match std::fs::read_to_string(super::network::slot_file(&self.sockets_dir, handle)) {
                Ok(text) => {
                    let slot = text.trim().parse::<u32>().map_err(|error| {
                        ExecutorError::Engine(format!("the slot of VM {handle} is not a number: {error}"))
                    })?;
                    if let Some((uid, _)) = self.owner_for(Some(slot))? {
                        kill_processes_of_uid(uid).await?;
                    }
                }
                // no slot record. With the folder still there, the VM's processes cannot be
                // found, so nothing is removed. With the folder gone the teardown went as far as the
                // slot, and the name is the last thing it left: it goes now.
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && !self.sockets_dir.join(handle).exists() =>
                {
                    let _ = std::fs::remove_file(resources_file(&self.sockets_dir, handle));
                    let _ = std::fs::remove_file(name_file(&self.sockets_dir, handle));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
                    && !name_file(&self.sockets_dir, handle).exists() => {}
                Err(error) => {
                    return Err(ExecutorError::Engine(format!(
                        "cannot read the slot of VM {handle}, so its processes cannot be found: {error}"
                    )))
                }
            }
        }
        if let Err(error) = std::fs::remove_file(&socket) {
            if error.kind() != std::io::ErrorKind::NotFound {
                warn!(%handle, %error, "failed to remove cloud-hypervisor API socket file");
            }
        }
        remove_disk_copy(&socket);
        // ADR-079 amendment 1: the guard, seed, slot and folder go with the VMM. The slot,
        // and with it the uid, is freed only once the folder is gone.
        self.teardown_guest(&socket).await;
        // ADR-033 §5: tap teardown happens last, only after the VM itself
        // is confirmed gone -- mirrors vm.delete's own idempotency, since
        // a retried remove() for an already-torn-down VM must not error
        // just because the tap (or the map entry recording it) is
        // already gone; a missing map entry here is not itself an error,
        // it just means there is nothing left to detach.
        // the tap is detached by its name, which is the handle, so a tap whose map entry an
        // earlier Agent kept is removed too.
        self.taps.lock().await.remove(handle);
        if let Err(error) = self.tap_backend.detach(handle) {
            warn!(%handle, %error, "failed to remove tap device after vm.delete");
        }
        Ok(())
    }

    /// ADR-033 §5: this workload's cumulative bandwidth counters, read
    /// from its tap device. See `bandwidth::read_bandwidth_for_interface`
    /// for the exact mechanism and direction convention.
    async fn bandwidth(&self, handle: &str) -> Result<WorkloadBandwidth, ExecutorError> {
        let attachment = self.tap_for_handle(handle).await?;
        crate::bandwidth::read_bandwidth_for_interface(
            &self.sys_root,
            &attachment.name,
            attachment.attached_at,
        )
    }

    /// ADR-033 §5: applies `egress_mbps` as a host-side `tc` ceiling
    /// against this workload's tap device. See
    /// `RateLimiter::apply_to_interface`'s doc comment for the exact
    /// mechanism; callers (`VmExecutor::apply_rate_limit_if_needed`) must
    /// only invoke this when `egress_mbps > 0`, the same convention
    /// `ContainerEngine::rate_limit`'s callers already follow.
    async fn rate_limit(&self, handle: &str, egress_mbps: i32) -> Result<(), ExecutorError> {
        let attachment = self.tap_for_handle(handle).await?;
        self.rate_limiter
            .apply_to_interface(&attachment.name, egress_mbps)
    }

    /// The VMM process of this VM, read from `/proc`: found by its full API socket path and the
    /// VM's uid (from its slot record), and read only when exactly one process fits.
    async fn vmm_reading(
        &self,
        handle: &str,
    ) -> Result<Option<super::usage::VmmReading>, ExecutorError> {
        let socket = self.socket_for_handle(handle)?;
        let Some(socket) = socket.to_str() else {
            return Ok(None);
        };
        let slot = std::fs::read_to_string(super::network::slot_file(&self.sockets_dir, handle))
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok());
        let Some(slot) = slot else {
            return Ok(None);
        };
        let Some((uid, _)) = self.owner_for(Some(slot))? else {
            return Ok(None);
        };
        let proc_root = std::path::Path::new("/proc");
        let Some(pid) = super::usage::find_vmm(proc_root, socket, uid) else {
            return Ok(None);
        };
        Ok(super::usage::read_vmm(proc_root, pid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[test]
    fn only_a_socket_with_no_listener_counts_as_a_gone_vm() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("vm.sock");
        let handle = path.to_string_lossy().to_string();
        let failure = || ExecutorError::Engine("request failed".to_string());

        assert!(matches!(
            unreachable_vmm(&handle, failure()),
            ExecutorError::NotFound(_)
        ));
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        assert!(matches!(
            unreachable_vmm(&handle, failure()),
            ExecutorError::Engine(_)
        ));
        drop(listener);
        assert!(matches!(
            unreachable_vmm(&handle, failure()),
            ExecutorError::NotFound(_)
        ));
    }

    // --- ADR-033 §6 security baseline: VmmSecurityPolicy::build's argv,
    // asserted field-by-field. This is the "real, not just documented"
    // half named in this module's top doc comment -- what's NOT proven
    // here is that a real setpriv + cloud-hypervisor process, run on a
    // real Linux host with real per-VM ids, actually ends up
    // with exactly CAP_NET_ADMIN and no more; that needs a real host (see
    // this PR's own description for the follow-up).

    fn args(command: &std::process::Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect()
    }

    #[test]
    fn security_baseline_wraps_the_vmm_with_setpriv_dropping_to_the_vms_own_id() {
        let policy = VmmSecurityPolicy::default();
        let command = policy
            .build(
                Path::new("/usr/local/bin/cloud-hypervisor"),
                Path::new("/tmp/wl-1/wl-1.sock"),
                (200001, 200001),
                &[],
                &[LandlockPath {
                    path: PathBuf::from("/usr/share/cloud-hypervisor/hypervisor-fw"),
                    writable: false,
                }],
            )
            .expect("build");

        assert_eq!(command.get_program().to_string_lossy(), "setpriv");
        let argv = args(&command);
        assert_eq!(
            argv,
            vec![
                "--reuid",
                "200001",
                "--regid",
                "200001",
                "--groups",
                "kvm",
                "--inh-caps=-all",
                "--bounding-set=-all",
                "--no-new-privs",
                "--",
                "/usr/local/bin/cloud-hypervisor",
                "--seccomp",
                "true",
                "--firmware",
                "/usr/share/cloud-hypervisor/hypervisor-fw",
                "--landlock",
                "--landlock-rules",
                "path=/tmp/wl-1,access=rw",
                "path=/usr/share/cloud-hypervisor/hypervisor-fw,access=r",
                "--api-socket",
                "/tmp/wl-1/wl-1.sock",
            ]
        );
    }

    #[test]
    fn security_baseline_grants_no_capability_and_no_privilege_gain() {
        // ADR-079 amendment 1: no capability at all, for any VM id and any kvm group.
        let policy = VmmSecurityPolicy {
            setpriv_binary: PathBuf::from("/usr/bin/setpriv"),
            kvm_group: "kvm-restricted".to_string(),
            seccomp: true,
            firmware: PathBuf::from("/opt/fw/hypervisor-fw"),
        };
        let command = policy
            .build(
                Path::new("cloud-hypervisor"),
                Path::new("wl/wl.sock"),
                (200007, 200007),
                &[],
                &[],
            )
            .expect("build");
        let argv = args(&command);
        assert!(argv.contains(&"200007".to_string()));
        assert!(argv.contains(&"kvm-restricted".to_string()));
        assert!(argv.contains(&"--inh-caps=-all".to_string()));
        assert!(argv.contains(&"--bounding-set=-all".to_string()));
        assert!(argv.contains(&"--no-new-privs".to_string()));
        assert!(
            !argv.iter().any(|arg| arg.contains("net_admin")),
            "no capability is granted"
        );
    }

    #[test]
    fn security_baseline_passes_seccomp_explicitly_never_relying_on_a_default() {
        let enabled = VmmSecurityPolicy::default();
        assert!(args(
            &enabled
                .build(
                    Path::new("cloud-hypervisor"),
                    Path::new("wl/wl.sock"),
                    (200000, 200000),
                    &[],
                    &[]
                )
                .expect("build")
        )
        .windows(2)
        .any(|pair| pair == ["--seccomp", "true"]));

        let disabled = VmmSecurityPolicy {
            seccomp: false,
            ..VmmSecurityPolicy::default()
        };
        assert!(args(
            &disabled
                .build(
                    Path::new("cloud-hypervisor"),
                    Path::new("wl/wl.sock"),
                    (200000, 200000),
                    &[],
                    &[]
                )
                .expect("build")
        )
        .windows(2)
        .any(|pair| pair == ["--seccomp", "false"]));
    }

    #[test]
    fn setpriv_binary_is_present_in_this_build_environment() {
        // Not a claim that a real cloud-hypervisor process was ever
        // wrapped and spawned with it (see this module's top doc
        // comment) -- only that the mechanism this security baseline
        // depends on is not itself missing/hypothetical here.
        let found = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).any(|dir| dir.join("setpriv").is_file()))
            .unwrap_or(false);
        assert!(found, "setpriv (util-linux) not found on PATH");
    }

    // --- CloudHypervisorEngine request-building / response-parsing
    // tests, against a FakeTransport (no real socket, no real process).

    type RecordedCall = (Method, String, Option<Vec<u8>>);

    #[derive(Default)]
    struct FakeTransport {
        calls: StdMutex<Vec<RecordedCall>>,
        responses: StdMutex<HashMap<String, (u16, Vec<u8>)>>,
    }

    impl FakeTransport {
        fn respond(&self, path: &str, status: u16, body: Vec<u8>) {
            self.responses
                .lock()
                .expect("responses lock")
                .insert(path.to_string(), (status, body));
        }
    }

    #[async_trait]
    impl VmmTransport for FakeTransport {
        async fn request(
            &self,
            method: Method,
            path: &str,
            body: Option<Vec<u8>>,
        ) -> Result<(u16, Vec<u8>), ExecutorError> {
            self.calls
                .lock()
                .expect("calls lock")
                .push((method, path.to_string(), body));
            Ok(self
                .responses
                .lock()
                .expect("responses lock")
                .get(path)
                .cloned()
                .unwrap_or((204, Vec::new())))
        }
    }

    struct FakeSpawner {
        calls: StdMutex<Vec<(PathBuf, PathBuf)>>,
        // The VM config each spawn was given on its command line.
        vm_args: StdMutex<Vec<Vec<String>>>,
        // ADR-033 §5: when true, spawn() fails every call -- used by the
        // tap-cleanup-on-failure tests below to exercise create()'s
        // cleanup path without needing vm.create itself to fail.
        fails: bool,
    }

    impl Default for FakeSpawner {
        fn default() -> Self {
            Self {
                calls: StdMutex::new(Vec::new()),
                vm_args: StdMutex::new(Vec::new()),
                fails: false,
            }
        }
    }

    impl FakeSpawner {
        fn failing() -> Self {
            Self {
                calls: StdMutex::new(Vec::new()),
                vm_args: StdMutex::new(Vec::new()),
                fails: true,
            }
        }
    }

    struct FakeProcessHandle {
        killed: Arc<StdMutex<bool>>,
    }

    #[async_trait]
    impl VmmProcessHandle for FakeProcessHandle {
        async fn kill(&mut self) -> Result<(), ExecutorError> {
            *self.killed.lock().expect("killed lock") = true;
            Ok(())
        }
    }

    #[async_trait]
    impl VmmProcessSpawner for FakeSpawner {
        async fn spawn(
            &self,
            binary: &Path,
            api_socket: &Path,
            _owner: Option<(u32, u32)>,
            vm_args: &[String],
            _extra_paths: &[LandlockPath],
        ) -> Result<Box<dyn VmmProcessHandle>, ExecutorError> {
            self.calls
                .lock()
                .expect("calls lock")
                .push((binary.to_path_buf(), api_socket.to_path_buf()));
            self.vm_args
                .lock()
                .expect("vm args lock")
                .push(vm_args.to_vec());
            if self.fails {
                return Err(ExecutorError::Engine("spawn failed (test)".to_string()));
            }
            Ok(Box::new(FakeProcessHandle {
                killed: Arc::new(StdMutex::new(false)),
            }))
        }
    }

    // --- ADR-033 §5: fakes for the tap-device networking seams
    // (`TapBackend`, `CommandRunner`), the same double-per-privileged-
    // mechanism pattern `FakeTransport`/`FakeSpawner` above already use.

    #[derive(Default)]
    pub(super) struct FakeTapBackend {
        pub(super) attached: StdMutex<Vec<String>>,
        pub(super) detached: StdMutex<Vec<String>>,
        attach_failures: StdMutex<HashMap<String, String>>,
        detach_failures: StdMutex<HashMap<String, String>>,
    }

    impl FakeTapBackend {
        fn fail_attach(&self, name: &str, reason: &str) {
            self.attach_failures
                .lock()
                .expect("attach failures lock")
                .insert(name.to_string(), reason.to_string());
        }

        fn fail_detach(&self, name: &str, reason: &str) {
            self.detach_failures
                .lock()
                .expect("detach failures lock")
                .insert(name.to_string(), reason.to_string());
        }
    }

    impl TapBackend for FakeTapBackend {
        fn attach(&self, name: &str, _owner: Option<(u32, u32)>) -> Result<(), ExecutorError> {
            self.attached
                .lock()
                .expect("attached lock")
                .push(name.to_string());
            if let Some(reason) = self.attach_failures.lock().expect("lock").get(name) {
                return Err(ExecutorError::Engine(reason.clone()));
            }
            Ok(())
        }

        fn assign(&self, _name: &str, _cidr: &str) -> Result<(), ExecutorError> {
            Ok(())
        }

        fn detach(&self, name: &str) -> Result<(), ExecutorError> {
            self.detached
                .lock()
                .expect("detached lock")
                .push(name.to_string());
            if let Some(reason) = self.detach_failures.lock().expect("lock").get(name) {
                return Err(ExecutorError::Engine(reason.clone()));
            }
            Ok(())
        }
    }

    #[derive(Default)]
    pub(super) struct FakeCommandRunner {
        pub(super) invocations: StdMutex<Vec<(String, Vec<String>)>>,
    }

    impl crate::rate_limit::CommandRunner for FakeCommandRunner {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<std::process::Output> {
            use std::os::unix::process::ExitStatusExt;
            self.invocations
                .lock()
                .expect("invocations lock")
                .push((program.to_string(), args.to_vec()));
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }
    }

    fn engine_with_fake_transport() -> (CloudHypervisorEngine, Arc<FakeTransport>) {
        let transport = Arc::new(FakeTransport::default());
        let transport_for_factory = transport.clone();
        let engine = CloudHypervisorEngine::for_test(
            Arc::new(FakeSpawner::default()),
            Arc::new(move |_socket_path: PathBuf| -> Arc<dyn VmmTransport> {
                transport_for_factory.clone()
            }),
        );
        (engine, transport)
    }

    /// Like `engine_with_fake_transport`, but also returns the
    /// `FakeTapBackend`/`FakeCommandRunner` doubles directly, for tests
    /// that assert on tap-device attach/detach calls or `tc` invocations
    /// rather than just Cloud Hypervisor API calls.
    fn engine_with_networking_fakes() -> (
        CloudHypervisorEngine,
        Arc<FakeTransport>,
        Arc<FakeTapBackend>,
        Arc<FakeCommandRunner>,
    ) {
        engine_with_networking_fakes_and_spawner(Arc::new(FakeSpawner::default()))
    }

    fn engine_with_networking_fakes_and_spawner(
        spawner: Arc<dyn VmmProcessSpawner>,
    ) -> (
        CloudHypervisorEngine,
        Arc<FakeTransport>,
        Arc<FakeTapBackend>,
        Arc<FakeCommandRunner>,
    ) {
        engine_with_networking_fakes_and_spawner_and_sysroot(spawner, std::env::temp_dir())
    }

    /// The fully general form -- also lets `bandwidth()`'s tests point
    /// counter reads at a fake `/sys/class/net` tree instead of the real
    /// root.
    fn engine_with_networking_fakes_and_spawner_and_sysroot(
        spawner: Arc<dyn VmmProcessSpawner>,
        sys_root: PathBuf,
    ) -> (
        CloudHypervisorEngine,
        Arc<FakeTransport>,
        Arc<FakeTapBackend>,
        Arc<FakeCommandRunner>,
    ) {
        let transport = Arc::new(FakeTransport::default());
        let transport_for_factory = transport.clone();
        let tap_backend = Arc::new(FakeTapBackend::default());
        let command_runner = Arc::new(FakeCommandRunner::default());
        let engine = CloudHypervisorEngine::for_test_full(
            spawner,
            Arc::new(move |_socket_path: PathBuf| -> Arc<dyn VmmTransport> {
                transport_for_factory.clone()
            }),
            tap_backend.clone(),
            command_runner.clone(),
            sys_root,
        );
        (engine, transport, tap_backend, command_runner)
    }

    /// A real image file with `contents`, unique to this call, so tests
    /// that run at once never share a source file.
    fn test_image(contents: &[u8]) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "openinfra-vm-image-{}-{index}.qcow2",
            std::process::id()
        ));
        // A minimal qcow2 v3 header (1 GiB virtual size, no backing file), then the contents.
        let mut bytes = vec![0u8; 80];
        bytes[0..4].copy_from_slice(b"QFI\xfb");
        bytes[4..8].copy_from_slice(&3u32.to_be_bytes());
        bytes[24..32].copy_from_slice(&(1u64 << 30).to_be_bytes());
        bytes.extend_from_slice(contents);
        std::fs::write(&path, bytes).expect("write the test image");
        path
    }

    fn spec() -> VmSpec {
        VmSpec {
            name: "wl-1".to_string(),
            vcpus: 2,
            memory_mb: 1024,
            image_path: test_image(b"image bytes"),
            firmware_path: PathBuf::new(),
        }
    }

    #[tokio::test]
    async fn create_puts_the_vm_config_on_the_command_line_and_sends_no_vm_create() {
        let transport = Arc::new(FakeTransport::default());
        let transport_for_factory = transport.clone();
        let spawner = Arc::new(FakeSpawner::default());
        let engine = CloudHypervisorEngine::for_test(
            spawner.clone(),
            Arc::new(move |_socket_path: PathBuf| -> Arc<dyn VmmTransport> {
                transport_for_factory.clone()
            }),
        );
        let handle = engine.create(&spec()).await.expect("create");
        // WK10: the handle is the VM's key, never a path.
        assert!(is_vm_key(&handle), "handle {handle}");
        // cloud-hypervisor v55 creates the VM from its own command line, so no vm.create is sent.
        assert!(transport.calls.lock().expect("calls").is_empty());

        let args = spawner.vm_args.lock().expect("vm args")[0].clone();
        let value_after = |flag: &str| {
            args.iter()
                .position(|arg| arg == flag)
                .and_then(|index| args.get(index + 1))
                .cloned()
        };
        assert_eq!(value_after("--cpus").as_deref(), Some("boot=2,max=2"));
        assert_eq!(
            value_after("--memory"),
            Some(format!("size={}", 1024 * MIB))
        );
        // The VM boots its own copy of the image, never the shared one.
        let copy = engine
            .socket_path(&spec().name)
            .with_extension("disk.qcow2");
        assert!(args
            .iter()
            .any(|arg| arg.starts_with(&format!("path={},", copy.display()))));
        assert_ne!(copy, spec().image_path);
        // The tap this engine attached is the one the VM uses.
        assert_eq!(
            value_after("--net"),
            Some(format!(
                "tap={}",
                crate::vm::tap::tap_device_name(&spec().name)
            ))
        );
        assert_eq!(value_after("--console").as_deref(), Some("off"));
        // the serial console is discarded unless the operator turns it on.
        assert_eq!(value_after("--serial").as_deref(), Some("off"));
    }

    #[tokio::test]
    async fn the_serial_console_is_a_file_only_when_the_operator_turns_it_on() {
        let transport = Arc::new(FakeTransport::default());
        let transport_for_factory = transport.clone();
        let spawner = Arc::new(FakeSpawner::default());
        let engine = CloudHypervisorEngine::for_test(
            spawner.clone(),
            Arc::new(move |_socket_path: PathBuf| -> Arc<dyn VmmTransport> {
                transport_for_factory.clone()
            }),
        )
        .with_serial_log(true);
        let handle = engine.create(&spec()).await.expect("create");
        let args = spawner.vm_args.lock().expect("vm args")[0].clone();
        let serial = args
            .iter()
            .position(|arg| arg == "--serial")
            .and_then(|index| args.get(index + 1))
            .cloned();
        let log = engine
            .socket_path(&spec().name)
            .with_extension("serial.log");
        assert_eq!(serial, Some(format!("file={}", log.display())));
        engine.remove(&handle).await.expect("remove");
    }

    /// A copy left by an earlier attempt that stopped before the VM was recorded does not block
    /// a new create for the same name: the new copy is the image.
    #[tokio::test]
    async fn a_leftover_copy_from_an_earlier_attempt_does_not_block_the_create() {
        let (engine, _transport) = engine_with_fake_transport();
        let spec = VmSpec {
            name: "wl-leftover-1".to_string(),
            ..spec()
        };
        let leftover = engine.socket_path(&spec.name).with_extension("disk.qcow2");
        std::fs::create_dir_all(leftover.parent().expect("parent")).expect("dir");
        std::fs::write(&leftover, b"left behind by a crash").expect("leftover");

        let handle = engine
            .create(&spec)
            .await
            .expect("create past the leftover");
        let copy = engine.socket_path(&spec.name).with_extension("disk.qcow2");
        assert_eq!(
            std::fs::read(&copy).expect("the new copy exists"),
            std::fs::read(&spec.image_path).expect("the image"),
            "the new copy is the image, not the leftover"
        );
        engine.remove(&handle).await.expect("remove");
    }

    #[tokio::test]
    async fn remove_takes_the_vms_image_copy_with_it() {
        let (engine, _transport) = engine_with_fake_transport();
        let handle = engine.create(&spec()).await.expect("create");
        let copy = engine
            .socket_path(&spec().name)
            .with_extension("disk.qcow2");
        assert!(copy.exists(), "the VM boots its own copy");

        engine.remove(&handle).await.expect("remove");

        assert!(!copy.exists(), "the copy goes with the VM");
    }

    /// Each VM boots its own copy of the image, so a guest cannot change
    /// the image another VM boots. Removing the VM removes its copy.
    /// a folder is handed over through its descriptor, and a link to a folder is refused.
    #[test]
    fn a_folder_is_handed_over_by_descriptor_and_a_link_is_refused() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = tempfile::tempdir().expect("dir");
        let folder = dir.path().join("vm");
        std::fs::create_dir(&folder).expect("folder");
        let meta = std::fs::metadata(&folder).expect("meta");
        hand_folder_to_vmm(&folder, (meta.uid(), meta.gid()), 0o750).expect("hand over");
        assert_eq!(
            std::fs::metadata(&folder)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o750
        );

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&folder, &link).expect("link");
        assert!(hand_folder_to_vmm(&link, (meta.uid(), meta.gid()), 0o750).is_err());
    }

    /// A missing image fails the create before any VM process is started.
    #[tokio::test]
    async fn a_missing_image_fails_the_create() {
        let (engine, transport) = engine_with_fake_transport();
        let spec = VmSpec {
            name: "wl-missing-1".to_string(),
            image_path: PathBuf::from("/nonexistent/openinfra-test-image.qcow2"),
            ..spec()
        };
        assert!(engine.create(&spec).await.is_err());
        assert!(transport.calls.lock().expect("calls").is_empty());
    }

    #[tokio::test]
    async fn start_and_stop_hit_the_documented_boot_and_shutdown_paths() {
        let (engine, transport) = engine_with_fake_transport();
        let handle = engine.create(&spec()).await.expect("create");

        engine.start(&handle).await.expect("start");
        engine.stop(&handle).await.expect("stop");

        let calls = transport.calls.lock().expect("calls");
        assert_eq!(calls[1].1, "/vm.boot");
        assert_eq!(calls[2].1, "/vm.shutdown");
    }

    #[tokio::test]
    async fn inspect_parses_the_running_state_from_vm_info() {
        let (engine, transport) = engine_with_fake_transport();
        let handle = engine.create(&spec()).await.expect("create");
        transport.respond(
            "/vm.info",
            200,
            serde_json::to_vec(&serde_json::json!({"state": "Running"})).unwrap(),
        );

        let observation = engine.inspect(&handle).await.expect("inspect");
        assert!(observation.running);
        assert_eq!(observation.status, "running");
    }

    #[tokio::test]
    async fn inspect_reports_not_running_for_a_shutdown_vm() {
        let (engine, transport) = engine_with_fake_transport();
        let handle = engine.create(&spec()).await.expect("create");
        transport.respond(
            "/vm.info",
            200,
            serde_json::to_vec(&serde_json::json!({"state": "Shutdown"})).unwrap(),
        );

        let observation = engine.inspect(&handle).await.expect("inspect");
        assert!(!observation.running);
        assert_eq!(observation.status, "shutdown");
    }

    #[tokio::test]
    async fn remove_deletes_and_treats_a_404_as_already_removed() {
        let (engine, transport) = engine_with_fake_transport();
        let handle = engine.create(&spec()).await.expect("create");
        transport.respond("/vm.delete", 404, Vec::new());

        engine.remove(&handle).await.expect("remove tolerates 404");
        assert!(
            !engine.processes.lock().await.contains_key(&handle),
            "the process handle must be dropped from tracking even on a 404 vm.delete"
        );
    }

    #[tokio::test]
    async fn spawner_is_invoked_with_the_configured_binary_and_a_per_vm_socket_path() {
        let spawner = Arc::new(FakeSpawner::default());
        let transport: Arc<dyn VmmTransport> = Arc::new(FakeTransport::default());
        let engine = CloudHypervisorEngine::for_test(
            spawner.clone(),
            Arc::new(move |_p: PathBuf| transport.clone()),
        );
        engine.create(&spec()).await.expect("create");

        let calls = spawner.calls.lock().expect("calls");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, PathBuf::from("cloud-hypervisor"));
        assert!(calls[0].1.ends_with(API_SOCKET_FILE));
    }

    // --- ADR-033 §5 / issue #176 point 1: tap-device networking wiring
    // (create/remove attach-detach, bandwidth/rate_limit), against the
    // FakeTapBackend/FakeCommandRunner doubles above -- see this module's
    // and vm::tap's top doc comments for exactly what this does and does
    // not prove (no real CAP_NET_ADMIN/kernel netlink socket here).

    #[test]
    fn the_version_is_read_and_an_old_one_is_refused() {
        assert_eq!(
            super::parse_cloud_hypervisor_version("cloud-hypervisor v55.0\n"),
            Some((55, 0))
        );
        assert_eq!(
            super::parse_cloud_hypervisor_version("cloud-hypervisor v54.9"),
            Some((54, 9))
        );
        assert!((54, 9) < super::MINIMUM_CLOUD_HYPERVISOR);
        assert_eq!(super::parse_cloud_hypervisor_version("garbage"), None);
    }

    #[tokio::test]
    async fn create_attaches_the_tap_device_before_calling_vm_create() {
        let (engine, _transport, tap_backend, _runner) = engine_with_networking_fakes();

        let handle = engine.create(&spec()).await.expect("create");

        let expected_tap = crate::vm::tap::tap_device_name(&spec().name);
        assert_eq!(
            tap_backend
                .attached
                .lock()
                .expect("attached lock")
                .as_slice(),
            &[expected_tap]
        );
        assert!(engine.taps.lock().await.contains_key(&handle));
    }

    #[tokio::test]
    async fn create_surfaces_a_tap_attach_failure_and_never_calls_vm_create() {
        let (engine, transport, tap_backend, _runner) = engine_with_networking_fakes();
        let expected_tap = crate::vm::tap::tap_device_name(&spec().name);
        tap_backend.fail_attach(&expected_tap, "RTNETLINK answers: Permission denied");

        let result = engine.create(&spec()).await;

        let error = result.expect_err("a tap attach failure must surface");
        assert!(error.to_string().contains("Permission denied"));
        assert!(
            transport.calls.lock().expect("calls lock").is_empty(),
            "vm.create must never be called when the tap could not be attached"
        );
    }

    #[tokio::test]
    async fn create_detaches_the_tap_device_when_the_vmm_process_fails_to_spawn() {
        let (engine, _transport, tap_backend, _runner) =
            engine_with_networking_fakes_and_spawner(Arc::new(FakeSpawner::failing()));

        let result = engine.create(&spec()).await;

        assert!(result.is_err());
        let expected_tap = crate::vm::tap::tap_device_name(&spec().name);
        assert_eq!(
            tap_backend.attached.lock().expect("lock").as_slice(),
            std::slice::from_ref(&expected_tap),
            "the tap must still have been attached before the spawn failure"
        );
        assert_eq!(
            tap_backend.detached.lock().expect("lock").as_slice(),
            std::slice::from_ref(&expected_tap),
            "a failed create() must clean up the tap device it already attached"
        );
    }

    #[tokio::test]
    async fn create_detaches_the_tap_device_when_the_vmm_cannot_start() {
        let tap_backend = Arc::new(FakeTapBackend::default());
        let engine = CloudHypervisorEngine::for_test_full(
            Arc::new(FakeSpawner {
                fails: true,
                ..FakeSpawner::default()
            }),
            Arc::new(|_socket_path: PathBuf| -> Arc<dyn VmmTransport> {
                Arc::new(FakeTransport::default())
            }),
            tap_backend.clone(),
            Arc::new(FakeCommandRunner::default()),
            std::env::temp_dir(),
        );

        let result = engine.create(&spec()).await;

        assert!(result.is_err());
        let expected_tap = crate::vm::tap::tap_device_name(&spec().name);
        assert_eq!(
            tap_backend.detached.lock().expect("lock").as_slice(),
            &[expected_tap],
            "a VMM that cannot start must not leave an orphaned tap device"
        );
    }

    #[tokio::test]
    async fn remove_detaches_the_tap_device_after_vm_delete_succeeds() {
        let (engine, _transport, tap_backend, _runner) = engine_with_networking_fakes();
        let handle = engine.create(&spec()).await.expect("create");
        let expected_tap = crate::vm::tap::tap_device_name(&spec().name);

        engine.remove(&handle).await.expect("remove");

        assert_eq!(
            tap_backend.detached.lock().expect("lock").as_slice(),
            &[expected_tap]
        );
        assert!(
            !engine.taps.lock().await.contains_key(&handle),
            "the tap attachment must be dropped from tracking after remove()"
        );
    }

    #[tokio::test]
    async fn remove_tolerates_a_tap_detach_failure_and_still_succeeds() {
        let (engine, _transport, tap_backend, _runner) = engine_with_networking_fakes();
        let handle = engine.create(&spec()).await.expect("create");
        let expected_tap = crate::vm::tap::tap_device_name(&spec().name);
        tap_backend.fail_detach(&expected_tap, "device busy");

        engine
            .remove(&handle)
            .await
            .expect("a tap detach failure must not fail remove() -- the VM itself is already gone");
    }

    #[tokio::test]
    async fn remove_is_idempotent_about_the_tap_when_called_twice() {
        let (engine, _transport, tap_backend, _runner) = engine_with_networking_fakes();
        let handle = engine.create(&spec()).await.expect("create");

        engine.remove(&handle).await.expect("first remove");
        engine
            .remove(&handle)
            .await
            .expect("second remove must also succeed");

        // every remove() detaches the tap by its name, which is the handle. A tap that is
        // already gone is not an error for the backend, so the second call detaches the same name.
        let tap_name = crate::vm::tap::tap_device_name(&spec().name);
        let detached = tap_backend.detached.lock().expect("lock").clone();
        assert_eq!(detached, vec![tap_name.clone(), tap_name]);
    }

    // VH22b: a VM with no slot record cannot have its processes found, so the kill is an error.
    // after a restart the tap map is empty, but the VM's tap is named by its handle, so the
    // limit can still be set.
    #[tokio::test]
    async fn a_rate_limit_after_a_restart_names_the_tap_by_the_handle() {
        let (engine, _transport, _tap_backend, _runner) = engine_with_networking_fakes();
        let handle = engine.create(&spec()).await.expect("create");
        engine.taps.lock().await.clear();
        engine
            .rate_limit(&handle, 5)
            .await
            .expect("limit after a restart");
    }

    // a teardown that stopped after the slot, with the folder gone and the name left, finishes
    // on a later remove: the name goes, and the answer is Ok.
    #[tokio::test]
    async fn a_remove_finishes_a_teardown_that_stopped_after_the_slot() {
        // Built by hand, not by create(): see the test above. The folder and the slot are gone, and the
        // name is what the teardown left.
        let (engine, _transport, _tap_backend, _runner) = engine_with_networking_fakes();
        let engine = with_a_network(engine);
        let key = vm_key(&spec().name);
        std::fs::create_dir_all(&engine.sockets_dir).expect("root");
        std::fs::write(name_file(&engine.sockets_dir, &key), spec().name).expect("name");

        engine
            .remove(&key)
            .await
            .expect("remove finishes the teardown");
        assert!(!name_file(&engine.sockets_dir, &key).exists());
    }

    // Low (engine.remove): a slot record that is gone while the VM's name stays is an error, and
    // nothing is removed.
    #[tokio::test]
    async fn remove_refuses_a_vm_whose_slot_record_is_gone_but_whose_name_stays() {
        // Built by hand, not by create(): the folder hand-off to the VMM's account needs root, and
        // the tests run unprivileged.
        let (engine, _transport, _tap_backend, _runner) = engine_with_networking_fakes();
        let engine = with_a_network(engine);
        let key = vm_key(&spec().name);
        std::fs::create_dir_all(engine.sockets_dir.join(&key)).expect("folder");
        std::fs::write(name_file(&engine.sockets_dir, &key), spec().name).expect("name");
        assert!(engine.remove(&key).await.is_err());
        assert!(engine.sockets_dir.join(&key).exists());
    }

    #[tokio::test]
    async fn kill_of_a_vm_with_no_slot_record_is_an_error() {
        let (engine, _transport, _tap_backend, _runner) = engine_with_networking_fakes();
        let engine = with_a_network(engine);
        assert!(engine.kill("oinfra0a1b2c3d").await.is_err());
    }

    // VH-hung: kill stops the VMM and keeps the folder, the disk copy and the tap for the data that stays.
    #[tokio::test]
    async fn a_slot_record_the_disk_cannot_read_is_kept_by_teardown() {
        // an unreadable slot record is not an absent one. The record stays, so its slot is
        // not handed to another VM.
        let (engine, _transport, _tap_backend, _runner) = engine_with_networking_fakes();
        let name = spec().name;
        let socket = engine.socket_path(&name);
        let root = socket
            .parent()
            .expect("folder")
            .parent()
            .expect("root")
            .to_path_buf();
        let key = vm_key(&name);
        // A record with no read permission: reading it fails with an error that is not NotFound.
        // Root reads any file, so as root there is nothing to test (CI runs unprivileged).
        let record = super::super::network::slot_file(&root, &key);
        std::fs::create_dir_all(&root).expect("root");
        std::fs::write(&record, "3").expect("slot record");
        std::fs::set_permissions(&record, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("permissions");
        if std::fs::read_to_string(&record).is_ok() {
            eprintln!("skipped: this process reads a file without permission (root)");
            return;
        }

        engine.teardown_guest(&socket).await;

        assert!(record.exists());
    }

    #[tokio::test]
    async fn kill_stops_the_vmm_and_keeps_the_folder_the_copy_and_the_tap() {
        let (engine, _transport, tap_backend, _runner) = engine_with_networking_fakes();
        let handle = engine.create(&spec()).await.expect("create");
        let socket = engine.socket_path(&spec().name);
        assert!(socket.parent().expect("folder").exists());

        engine.kill(&handle).await.expect("kill");

        assert!(socket.parent().expect("folder").exists());
        assert!(disk_copy_path(&socket).exists());
        assert!(tap_backend.detached.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn bandwidth_reads_the_attached_taps_counters() {
        let directory = tempfile::tempdir().expect("dir");
        let (engine, _transport, _tap_backend, _runner) =
            engine_with_networking_fakes_and_spawner_and_sysroot(
                Arc::new(FakeSpawner::default()),
                directory.path().to_path_buf(),
            );
        let handle = engine.create(&spec()).await.expect("create");
        let tap_name = crate::vm::tap::tap_device_name(&spec().name);
        std::fs::create_dir_all(
            directory
                .path()
                .join("sys/class/net")
                .join(&tap_name)
                .join("statistics"),
        )
        .expect("create fixture dirs");
        std::fs::write(
            directory
                .path()
                .join("sys/class/net")
                .join(&tap_name)
                .join("statistics/rx_bytes"),
            "1024\n",
        )
        .expect("write rx_bytes");
        std::fs::write(
            directory
                .path()
                .join("sys/class/net")
                .join(&tap_name)
                .join("statistics/tx_bytes"),
            "2048\n",
        )
        .expect("write tx_bytes");

        let reading = engine.bandwidth(&handle).await.expect("bandwidth");

        assert_eq!(reading.egress_bytes_total, 1024);
        assert_eq!(reading.ingress_bytes_total, 2048);
    }

    #[tokio::test]
    async fn bandwidth_fails_clearly_for_an_unrecognized_handle() {
        let (engine, _transport, _tap_backend, _runner) = engine_with_networking_fakes();

        let result = engine.bandwidth("/no/such/vm.sock").await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn rate_limit_applies_tc_directly_to_the_tap_device_by_name() {
        let (engine, _transport, _tap_backend, runner) = engine_with_networking_fakes();
        let handle = engine.create(&spec()).await.expect("create");
        let expected_tap = crate::vm::tap::tap_device_name(&spec().name);

        engine.rate_limit(&handle, 75).await.expect("rate_limit");

        let invocations = runner.invocations.lock().expect("invocations lock");
        let commands: Vec<String> = invocations
            .iter()
            .map(|(program, args)| format!("{program} {}", args.join(" ")))
            .collect();
        // What the VM sends arrives on the tap's ingress: the policer. What it
        // receives is what the host transmits: the root qdisc.
        assert_eq!(
            commands,
            [
                format!("tc qdisc replace dev {expected_tap} handle ffff: ingress"),
                format!(
                    "tc filter replace dev {expected_tap} parent ffff: protocol all pref 1 \
                     handle 800::1 u32 match u32 0 0 police rate 75mbit burst 2343750 mtu 65535 \
                     drop flowid :1"
                ),
                format!(
                    "tc qdisc replace dev {expected_tap} root tbf rate 75mbit burst 32768 \
                     latency 50ms"
                ),
            ]
        );
    }

    #[tokio::test]
    async fn rate_limit_fails_clearly_for_an_unrecognized_handle() {
        let (engine, _transport, _tap_backend, runner) = engine_with_networking_fakes();

        let result = engine.rate_limit("/no/such/vm.sock", 50).await;

        assert!(result.is_err());
        assert!(
            runner.invocations.lock().expect("lock").is_empty(),
            "tc must never be invoked for a handle this engine never created"
        );
    }

    // --- UnixSocketTransport tests, against a real Unix-domain-socket
    // HTTP server (hyperlocal's server side) standing in for Cloud
    // Hypervisor -- see this module's and vm/mod.rs's doc comments for
    // exactly what this does and does not prove.

    #[tokio::test]
    async fn unix_socket_transport_round_trips_a_real_request_over_a_real_socket() {
        use hyper::service::{make_service_fn, service_fn};
        use hyper::{Body as HyperBody, Response, Server};
        use hyperlocal::UnixServerExt;

        let directory = tempfile::tempdir().expect("dir");
        let socket_path = directory.path().join("fake-ch.sock");
        let bound_path = socket_path.clone();

        let make_service = make_service_fn(move |_| {
            let socket_path = bound_path.clone();
            async move {
                Ok::<_, hyper::Error>(service_fn(move |req: Request<HyperBody>| {
                    let _ = &socket_path;
                    async move {
                        assert_eq!(req.uri().path(), "/api/v1/vm.info");
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(200)
                                .body(HyperBody::from(r#"{"state":"Running"}"#))
                                .unwrap(),
                        )
                    }
                }))
            }
        });
        let server = Server::bind_unix(&socket_path)
            .expect("bind fake cloud-hypervisor socket")
            .serve(make_service);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = server.with_graceful_shutdown(async {
            shutdown_rx.await.ok();
        });
        tokio::spawn(server);

        let transport = UnixSocketTransport::new(socket_path);
        let (status, body) = transport
            .request(Method::GET, "/vm.info", None)
            .await
            .expect("real unix socket request");

        shutdown_tx.send(()).ok();

        assert_eq!(status, 200);
        let value: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(value["state"], "Running");
    }

    /// The engine with a VM network (a subnet, and ids for its slots), so slot and name records are kept.
    fn with_a_network(mut engine: CloudHypervisorEngine) -> CloudHypervisorEngine {
        engine.network = Some(VmNetwork {
            subnet: super::super::network::VmSubnet::parse("10.200.0.0/24", 4).expect("subnet"),
            runner: Arc::new(FakeCommandRunner::default()),
            ids: super::super::ids::IdRange::parse("1500000000-1500000003").expect("ids"),
        });
        std::fs::create_dir_all(&engine.sockets_dir).expect("sockets root");
        engine
    }

    /// Two workload names whose keys collide: 32 bits of a hash, so a search finds one quickly.
    fn colliding_names() -> (String, String) {
        let mut seen = HashMap::new();
        for i in 0..2_000_000u32 {
            let name = format!("openinfra-collide-{i}");
            if let Some(earlier) = seen.insert(vm_key(&name), name.clone()) {
                return (earlier, name);
            }
        }
        panic!("no colliding names in the first two million");
    }

    // a second workload whose key a live VM holds is refused, and the live VM's records stay.
    // The reservation is tested alone: a full create hands the folder to the VM's uid, which needs root.
    #[tokio::test]
    async fn a_key_held_by_another_workload_is_refused_and_its_records_are_kept() {
        let (first_name, second_name) = colliding_names();
        let (engine, _transport, _tap_backend, _runner) = engine_with_networking_fakes();
        let engine = with_a_network(engine);
        let network = engine.network.clone().expect("network");
        let mut first = spec();
        first.name = first_name.clone();
        let mut second = spec();
        second.name = second_name.clone();
        engine
            .reserve_slot(&network, &first, &engine.socket_path(&first_name))
            .await
            .expect("first reservation");

        let root = engine.sockets_dir.clone();
        let key = vm_key(&first_name);
        let slot_before =
            std::fs::read_to_string(super::super::network::slot_file(&root, &key)).expect("slot");
        let refused = engine
            .reserve_slot(&network, &second, &engine.socket_path(&second_name))
            .await;
        assert!(
            matches!(refused, Err(ExecutorError::InvalidRequest(_))),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read_to_string(super::super::network::slot_file(&root, &key)).expect("slot"),
            slot_before
        );
        assert_eq!(
            std::fs::read_to_string(name_file(&root, &key)).expect("name"),
            first_name
        );
    }

    // a VMM that will not delete (here it answers an error) is killed anyway, and the
    // remove still completes, so its slot and lease are not held for ever. The slot is reserved
    // alone, as above, so no folder is handed to the VM's uid.
    #[tokio::test]
    async fn a_vmm_that_will_not_delete_is_still_removed_and_its_slot_freed() {
        let (engine, transport, _tap_backend, _runner) = engine_with_networking_fakes();
        let engine = with_a_network(engine);
        let network = engine.network.clone().expect("network");
        let workload = spec();
        engine
            .reserve_slot(&network, &workload, &engine.socket_path(&workload.name))
            .await
            .expect("reservation");
        let handle = vm_key(&workload.name);
        transport.respond("/vm.delete", 500, b"busy".to_vec());
        engine
            .remove(&handle)
            .await
            .expect("remove completes when vm.delete answers an error");
        assert!(!super::super::network::slot_file(&engine.sockets_dir, &handle).exists());
        assert!(!name_file(&engine.sockets_dir, &handle).exists());
    }
}

#[cfg(test)]
mod handle_and_uid_tests {
    use super::*;

    #[test]
    fn a_handle_is_a_vm_key_and_never_a_path() {
        assert!(is_vm_key("oinfra1a2b3c4d"));
        assert!(!is_vm_key("/var/lib/openinfra-vm/oinfra1a2b3c4d/api.sock"));
        assert!(!is_vm_key("oinfra1A2B3C4D"));
        assert!(!is_vm_key("oinfra1a2b3c4"));
        assert!(!is_vm_key("oinfra1a2b3c4d/"));
        assert!(!is_vm_key("oinfra1a2b3c4g"));
    }

    #[tokio::test]
    async fn an_api_answer_past_the_limit_is_refused_and_a_small_one_is_read() {
        let small = read_limited(hyper::Body::from(vec![b'x'; 100]), 1024).await;
        assert_eq!(small.expect("small answer").len(), 100);
        let large = read_limited(hyper::Body::from(vec![b'x'; 2048]), 1024).await;
        assert!(matches!(large, Err(ExecutorError::Engine(_))), "{large:?}");
    }

    #[test]
    fn the_processes_of_a_uid_include_this_one_and_no_other_uid() {
        // SAFETY: getuid(2) takes no arguments and cannot fail.
        let own = unsafe { libc::getuid() };
        assert!(processes_running_as(own).contains(&(std::process::id() as i32)));
        assert!(!processes_running_as(u32::MAX - 1).contains(&(std::process::id() as i32)));
    }
}
