//! ADR-079 amendment 1, the Agent path on a real host. `VmExecutor::connect` (every start-up
//! check included) deploys a VM, the guest answers HTTP on its port, stop leaves nothing behind,
//! a second start works on the freed slot, and a guest is isolated from the host and from another
//! guest.
//!
//! Ignored by default: it needs root, KVM, cloud-hypervisor, the firmware, an isolation table,
//! and an image that serves HTTP and runs the isolation probe (`.github/workflows/vm-boot-proof.yml`
//! builds that image and runs this test).

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use super::cloud_hypervisor::{vm_key, API_SOCKET_FILE};
use super::*;
use agent_api::{AgentEvent, AgentGrpcServer};
use agent_core::AgentConfig;
use tracing::warn;

/// The port the guest's HTTP server listens on (the image's `openinfra-serve` unit).
const GUEST_PORT: u16 = 8080;
/// The host port the isolation probe tries on the host (a listener this test keeps open).
const HOST_PORT: u16 = 9099;
const SERVED: &str = "OPENINFRA-GUEST-OK";
const ISOLATION_MARKER: &str = "OPENINFRA-ISOLATION";
const BOOT_TIMEOUT: Duration = Duration::from_secs(420);

/// The folder and tap key of the VM for workload `id`: the executor names the VM
/// `openinfra-<id>`, and keys its folder by that name's tap name.
fn key_of(id: &str) -> String {
    vm_key(&format!("openinfra-{id}"))
}

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// Hands the executor the prepared image instead of a download. The image is copied to the
/// VM's own folder as the executor would copy a download, and its hash is the one it is given.
struct LocalImage {
    path: PathBuf,
    sha256: String,
}

#[async_trait::async_trait]
impl image::ImageFetcher for LocalImage {
    async fn fetch_to_file(&self, _url: &str, dest: &Path) -> Result<String, ExecutorError> {
        std::fs::copy(&self.path, dest)
            .map_err(|error| ExecutorError::Engine(format!("copying the proof image: {error}")))?;
        Ok(self.sha256.clone())
    }
}

fn request(workload_id: &str, sha256: &str) -> VmDeployRequest {
    let lease_end = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 3600;
    VmDeployRequest {
        workload_id: workload_id.to_string(),
        lease_id: workload_id.to_string(),
        vcpus: 1,
        memory_mb: 512,
        vm_image_url: "https://images.invalid/proof.qcow2".to_string(),
        vm_image_sha256: sha256.to_string(),
        lease_end,
        egress_mbps: 0,
    }
}

/// One HTTP GET to the guest. None while nothing answers.
fn http_get(address: SocketAddr) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: guest\r\n\r\n")
        .ok()?;
    let mut body = String::new();
    let _ = stream.read_to_string(&mut body);
    Some(body)
}

fn wait_until(what: &str, timeout: Duration, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// On a timeout, the host's side of the guest: the tap's link state and counters, its neighbour
/// entry, and the guard's counters. A drop counter that rises means the rules, not the guest.
fn host_diagnostics(sockets: &Path, id: &str) -> String {
    let key = key_of(id);
    let tap = key.clone();
    let slot = std::fs::read_to_string(sockets.join(format!("{key}.slot")))
        .unwrap_or_else(|_| "?".to_string());
    let run = |program: &str, args: &[&str]| {
        Command::new(program)
            .args(args)
            .output()
            .map(|out| {
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
            })
            .unwrap_or_else(|error| format!("{program} failed: {error}"))
    };
    let slot_number: String = slot.trim().to_string();
    let guard_table = if slot_number.parse::<u32>().is_ok() {
        super::firewall::guard_tables(slot_number.parse().unwrap()).0
    } else {
        "?".to_string()
    };
    format!(
        "tap {tap} (slot {slot_number}):\n{}\nneighbours on the tap:\n{}\nguard table {guard_table}:\n{}\nisolation table counters:\n{}",
        run("ip", &["-s", "link", "show", &tap]),
        run("ip", &["neigh", "show", "dev", &tap]),
        run("nft", &["list", "table", "inet", &guard_table]),
        run("nft", &["list", "tables"]),
    ) + &format!(
        "\ncloud-hypervisor processes and their tun descriptors:\n{}",
        run("sh", &["-c", "for p in $(pgrep -x cloud-hypervisor); do echo pid $p; ls -l /proc/$p/fd 2>/dev/null | grep -i tun || echo no tun fd; done; pgrep -x cloud-hypervisor >/dev/null || echo no cloud-hypervisor process"]),
    )
}

/// On a timeout, the guest's own boot output, so a failure says what the guest did: the lines
/// about cloud-init, the network and the proof's own units, then the end of the log.
fn serial_tail(sockets: &Path, id: &str) -> String {
    let log = sockets.join(key_of(id)).join("api.serial.log");
    match std::fs::read_to_string(&log) {
        Ok(text) => {
            let plain: String = text.chars().filter(|c| *c != '\u{1b}').collect();
            let lines: Vec<&str> = plain.lines().collect();
            let about = |line: &&str| {
                [
                    "cloud-init",
                    "openinfra",
                    "ens",
                    "enp",
                    "eth",
                    "network",
                    "Failed",
                    "failed",
                    "error",
                ]
                .iter()
                .any(|word| line.contains(word))
            };
            let relevant: Vec<&str> = lines.iter().copied().filter(about).collect();
            let from = lines.len().saturating_sub(60);
            format!(
                "serial log ({} lines). Relevant lines ({}):\n{}\nLast 60 lines:\n{}",
                lines.len(),
                relevant.len(),
                relevant.join("\n"),
                lines[from..].join("\n")
            )
        }
        Err(error) => format!("no serial log at {}: {error}", log.display()),
    }
}

/// The slot the executor recorded for `name` (its uid is START+slot).
fn slot_of(sockets: &Path, name: &str) -> u32 {
    std::fs::read_to_string(sockets.join(format!("{}.slot", key_of(name))))
        .expect("the slot record")
        .trim()
        .parse()
        .expect("a slot number")
}

fn guest_address(subnet: &network::VmSubnet, slot: u32) -> Ipv4Addr {
    subnet.addresses_for(slot).expect("addresses").guest
}

fn succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Everything a stopped VM must no longer have: its process, folder, slot record, tap and the
/// firewall tables of its slot. An empty list is the required answer.
fn traces_left(sockets: &Path, name: &str, slot: u32, tap: &str) -> Vec<String> {
    let mut left = Vec::new();
    let key = key_of(name);
    let socket = sockets.join(&key).join(API_SOCKET_FILE);
    if succeeds("pgrep", &["-f", &socket.to_string_lossy()]) {
        left.push(format!("a cloud-hypervisor process still runs for {name}"));
    }
    if sockets.join(&key).exists() {
        // List what is still inside, with its owner, so a folder that will not go says why.
        let entries: Vec<String> = std::fs::read_dir(sockets.join(&key))
            .map(|dir| {
                dir.flatten()
                    .map(|entry| {
                        let meta = entry.metadata().ok();
                        format!(
                            "{} (uid {}, {} bytes)",
                            entry.file_name().to_string_lossy(),
                            meta.as_ref()
                                .map(std::os::unix::fs::MetadataExt::uid)
                                .unwrap_or(0),
                            meta.map(|m| m.len()).unwrap_or(0)
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        left.push(format!(
            "the folder {} still exists with {entries:?}",
            sockets.join(&key).display()
        ));
    }
    if sockets.join(format!("{key}.slot")).exists() {
        left.push(format!("the slot record of {name} still exists"));
    }
    if succeeds("ip", &["link", "show", tap]) {
        left.push(format!("tap {tap} still exists"));
    }
    let (filter, nat) = super::firewall::guard_tables(slot);
    if succeeds("nft", &["list", "table", "inet", &filter]) {
        left.push(format!("firewall table {filter} still exists"));
    }
    if succeeds("nft", &["list", "table", "ip", &nat]) {
        left.push(format!("firewall table {nat} still exists"));
    }
    left
}

/// The isolation probe's result line in a guest's serial log, once it has run.
fn isolation_line(serial_log: &Path) -> Option<String> {
    std::fs::read_to_string(serial_log)
        .ok()?
        .lines()
        .find(|line| line.contains(ISOLATION_MARKER))
        .map(str::to_string)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, KVM, cloud-hypervisor, firmware, an isolation table and the proof image: run by the boot-proof workflow"]
async fn deploy_serve_stop_restart_and_isolation() {
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let subnet_text = required("OPENINFRA_AGENT_VM_SUBNET");
    let subnet = network::VmSubnet::parse(&subnet_text, 2).expect("the subnet");
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");

    let state_dir = tempfile::tempdir().expect("state dir");
    let state = Arc::new(LocalState::open(state_dir.path()).expect("state"));
    let settings = ExecutorSettings {
        vm_enabled: true,
        max_vm_workloads: 2,
        vm_sockets_dir: sockets.clone(),
        cloud_hypervisor_binary: PathBuf::from(required("OPENINFRA_VM_PROOF_CLOUD_HYPERVISOR")),
        vm_subnet: Some(subnet_text.clone()),
        vm_id_range: Some(required("OPENINFRA_AGENT_VM_ID_RANGE")),
        vm_firmware: Some(PathBuf::from(required("OPENINFRA_AGENT_VM_FIRMWARE"))),
        // The proof reads the guests' serial output (the isolation line), so the console is kept.
        vm_serial_log: true,
        vm_disk_limit_bytes: 10 << 30,
        ..ExecutorSettings::default()
    };
    // The real start-up path: every check `connect` makes runs here too.
    let mut executor = VmExecutor::connect(state, settings, None)
        .await
        .expect("the VM backend starts");
    executor.image_fetcher = Arc::new(LocalImage {
        path: PathBuf::from(required("OPENINFRA_VM_PROOF_IMAGE")),
        sha256: sha256.clone(),
    });

    // Host-side listener for the isolation probe: a guest must not reach it.
    let _host_listener = TcpListener::bind(("0.0.0.0", HOST_PORT)).expect("host listener");

    // 1. Deploy. The guest answers HTTP on its port.
    let first = "5f0c2a10-0000-4000-8000-00000000000a";
    executor
        .deploy(request(first, &sha256))
        .await
        .expect("deploy");
    let first_slot = slot_of(&sockets, first);
    let first_guest = SocketAddr::from((guest_address(&subnet, first_slot), GUEST_PORT));
    let answered = || http_get(first_guest).is_some_and(|body| body.contains(SERVED));
    let deadline = Instant::now() + BOOT_TIMEOUT;
    while !answered() {
        if Instant::now() >= deadline {
            panic!(
                "the guest at {first_guest} never answered HTTP\n{}\n{}",
                host_diagnostics(&sockets, first),
                serial_tail(&sockets, first)
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    eprintln!("proof: {first} served on slot {first_slot} at {first_guest}");

    // 2. Stop. Nothing is left behind.
    let first_tap = key_of(first);
    executor.stop(first).await.expect("stop");
    let left = traces_left(&sockets, first, first_slot, &first_tap);
    assert!(left.is_empty(), "after stop: {left:?}");
    eprintln!("proof: nothing left after stop of {first}");

    // 3. Second start: the freed slot (and its uid) comes back, and the guest serves again.
    let second = "5f0c2a10-0000-4000-8000-00000000000b";
    executor
        .deploy(request(second, &sha256))
        .await
        .expect("second deploy");
    let second_slot = slot_of(&sockets, second);
    assert_eq!(second_slot, first_slot, "the freed slot is reused");
    let second_guest = SocketAddr::from((guest_address(&subnet, second_slot), GUEST_PORT));
    wait_until("the second start's HTTP answer", BOOT_TIMEOUT, || {
        http_get(second_guest).is_some_and(|body| body.contains(SERVED))
    });
    eprintln!("proof: {second} served again on slot {second_slot}");

    // 4. Isolation: a third guest runs beside it. Its probe must reach neither the host's
    // listener nor the second guest's port.
    let third = "5f0c2a10-0000-4000-8000-00000000000c";
    executor
        .deploy(request(third, &sha256))
        .await
        .expect("third deploy");
    let third_slot = slot_of(&sockets, third);
    let serial = sockets.join(key_of(third)).join("api.serial.log");
    let deadline = Instant::now() + BOOT_TIMEOUT;
    while isolation_line(&serial).is_none() {
        if Instant::now() >= deadline {
            panic!(
                "the isolation probe's result never reached the serial log\n{}\n{}",
                host_diagnostics(&sockets, third),
                serial_tail(&sockets, third)
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    let line = isolation_line(&serial).expect("the probe line");
    eprintln!("proof: {line}");
    assert!(
        line.contains(&format!("host_{HOST_PORT}=blocked")),
        "a guest reached the host's own service: {line}"
    );
    assert!(
        line.contains("peers_8080=none"),
        "a guest reached another guest: {line}"
    );

    // 5. Stop the rest. Nothing is left behind by any of them.
    let mut traces = Vec::new();
    for (name, slot) in [(second, second_slot), (third, third_slot)] {
        executor.stop(name).await.expect("stop");
        traces.extend(traces_left(&sockets, name, slot, &key_of(name)));
    }
    assert!(traces.is_empty(), "after stopping all: {traces:?}");
    eprintln!("proof: nothing left after stopping all three");
}

/// The VMM process of VM `name`, by its API socket path. None when no such process runs.
fn vmm_pid(sockets: &Path, name: &str) -> Option<u32> {
    let socket = sockets.join(key_of(name)).join(API_SOCKET_FILE);
    let out = Command::new("pgrep")
        .args(["-f", &socket.to_string_lossy()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()?
        .trim()
        .parse()
        .ok()
}

/// what the kernel says about the real VMM while it runs. Its real uid is the slot's uid
/// (START + slot), no capability is left in its bounding set, no_new_privs is set, and seccomp
/// is on. Returns every line that does not hold; empty is the answer.
fn vmm_proc_problems(pid: u32, expected_uid: u32) -> Vec<String> {
    let status = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(text) => text,
        Err(error) => return vec![format!("cannot read /proc/{pid}/status: {error}")],
    };
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(|rest| rest.trim().to_string())
            .unwrap_or_default()
    };
    let mut problems = Vec::new();
    let uid = field("Uid:");
    if !uid
        .split_whitespace()
        .next()
        .is_some_and(|real| real == expected_uid.to_string())
    {
        problems.push(format!(
            "Uid is {uid}, expected the slot uid {expected_uid}"
        ));
    }
    if field("CapBnd:") != "0000000000000000" {
        problems.push(format!("CapBnd is {}, expected none", field("CapBnd:")));
    }
    if field("NoNewPrivs:") != "1" {
        problems.push(format!(
            "NoNewPrivs is {}, expected 1",
            field("NoNewPrivs:")
        ));
    }
    if field("Seccomp:") == "0" || field("Seccomp:").is_empty() {
        problems.push(format!(
            "Seccomp is {}, expected a filter",
            field("Seccomp:")
        ));
    }
    problems
}

/// and the Agent restart: the real VMM runs with the Agent's own restrictions, and an Agent
/// that starts again with the VM still running finds the same VM (same process), serves it, and
/// stops it with nothing left.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, KVM, cloud-hypervisor, firmware, an isolation table and the proof image: run by the boot-proof workflow"]
async fn the_vmm_is_confined_and_survives_an_agent_restart() {
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let subnet_text = required("OPENINFRA_AGENT_VM_SUBNET");
    let subnet = network::VmSubnet::parse(&subnet_text, 2).expect("the subnet");
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");
    let id_range = required("OPENINFRA_AGENT_VM_ID_RANGE");
    let uid_start: u32 = id_range
        .split('-')
        .next()
        .and_then(|start| start.parse().ok())
        .expect("the uid range start");

    let state_dir = tempfile::tempdir().expect("state dir");
    let state = Arc::new(LocalState::open(state_dir.path()).expect("state"));
    let settings = || ExecutorSettings {
        vm_enabled: true,
        max_vm_workloads: 2,
        vm_sockets_dir: sockets.clone(),
        cloud_hypervisor_binary: PathBuf::from(required("OPENINFRA_VM_PROOF_CLOUD_HYPERVISOR")),
        vm_subnet: Some(subnet_text.clone()),
        vm_id_range: Some(id_range.clone()),
        vm_firmware: Some(PathBuf::from(required("OPENINFRA_AGENT_VM_FIRMWARE"))),
        vm_serial_log: true,
        vm_disk_limit_bytes: 10 << 30,
        ..ExecutorSettings::default()
    };
    let fetcher = || {
        Arc::new(LocalImage {
            path: PathBuf::from(required("OPENINFRA_VM_PROOF_IMAGE")),
            sha256: sha256.clone(),
        })
    };

    let id = "5f0c2a10-0000-4000-8000-00000000000d";
    let mut executor = VmExecutor::connect(state.clone(), settings(), None)
        .await
        .expect("the VM backend starts");
    executor.image_fetcher = fetcher();
    executor.deploy(request(id, &sha256)).await.expect("deploy");
    let slot = slot_of(&sockets, id);
    let guest = SocketAddr::from((guest_address(&subnet, slot), GUEST_PORT));
    wait_until("the guest's HTTP answer", BOOT_TIMEOUT, || {
        http_get(guest).is_some_and(|body| body.contains(SERVED))
    });
    let pid = vmm_pid(&sockets, id).expect("the VMM process");
    let problems = vmm_proc_problems(pid, uid_start + slot);
    assert!(problems.is_empty(), "the VMM is not confined: {problems:?}");
    eprintln!(
        "proof: VMM {pid} runs as uid {} with its confinement",
        uid_start + slot
    );

    // The Agent goes away without stopping anything, as after a SIGKILL. A drop would run the
    // kill-on-drop of the VMM's child handle, which a SIGKILL never does, so the executor is
    // forgotten instead: no destructor runs, and the VMM keeps running.
    std::mem::forget(executor);
    assert_eq!(
        vmm_pid(&sockets, id),
        Some(pid),
        "the VMM survives the Agent"
    );

    // The Agent starts again. Its start-up checks find the VM, which is the same process.
    let mut restarted = VmExecutor::connect(state.clone(), settings(), None)
        .await
        .expect("the VM backend starts again");
    restarted.image_fetcher = fetcher();
    assert_eq!(
        vmm_pid(&sockets, id),
        Some(pid),
        "the restarted Agent keeps the same VM"
    );
    wait_until("the guest answers after the restart", BOOT_TIMEOUT, || {
        http_get(guest).is_some_and(|body| body.contains(SERVED))
    });
    eprintln!("proof: after the restart {id} is the same VMM {pid} and serves again");

    restarted.stop(id).await.expect("stop");
    let left = traces_left(&sockets, id, slot, &key_of(id));
    assert!(left.is_empty(), "after stop: {left:?}");
    eprintln!("proof: nothing left after stop of {id}");
}

/// The address of the proof's Agent process. Only the proof's own test sets it (see
/// `agent_process_for_the_proof`): the shipped agent-cli reads no such variable.
const AGENT_ADDR_ENV: &str = "OPENINFRA_VM_PROOF_AGENT_ADDR";
const AGENT_STATE_ENV: &str = "OPENINFRA_VM_PROOF_STATE_DIR";

fn proof_settings(sockets: &Path) -> ExecutorSettings {
    ExecutorSettings {
        vm_enabled: true,
        max_vm_workloads: 2,
        vm_sockets_dir: sockets.to_path_buf(),
        cloud_hypervisor_binary: PathBuf::from(required("OPENINFRA_VM_PROOF_CLOUD_HYPERVISOR")),
        vm_subnet: Some(required("OPENINFRA_AGENT_VM_SUBNET")),
        vm_id_range: Some(required("OPENINFRA_AGENT_VM_ID_RANGE")),
        vm_firmware: Some(PathBuf::from(required("OPENINFRA_AGENT_VM_FIRMWARE"))),
        vm_serial_log: true,
        vm_disk_limit_bytes: 10 << 30,
        ..ExecutorSettings::default()
    }
}

/// The Agent process of the proof. It is this test binary, started by
/// `the_agent_process_serves_a_vm_over_grpc_through_kill_and_term`, and it does nothing unless that
/// test sets the address. It starts the real executor (`VmExecutor::connect`, with its recovery),
/// serves the real gRPC handler (`AgentGrpcServer`) on loopback plaintext, and runs the same
/// event dispatch as agent-cli's main (a copy: see the proof's report). On SIGTERM it stops
/// serving and returns, leaving its VMs running.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "an Agent process for the proof above: started by that test, not by hand"]
async fn agent_process_for_the_proof() {
    let Ok(address) = std::env::var(AGENT_ADDR_ENV) else {
        return;
    };
    let address: SocketAddr = address.parse().expect("the proof's address");
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let state_dir = PathBuf::from(required(AGENT_STATE_ENV));
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");
    let state = Arc::new(LocalState::open(&state_dir).expect("state"));

    let mut executor = VmExecutor::connect(state.clone(), proof_settings(&sockets), None)
        .await
        .expect("the VM backend starts");
    // Test code only: the image comes from the runner, not from a URL (is not loosened).
    executor.image_fetcher = Arc::new(LocalImage {
        path: PathBuf::from(required("OPENINFRA_VM_PROOF_IMAGE")),
        sha256,
    });
    let executor = Arc::new(executor);
    let vm_for_lease = Arc::clone(&executor);
    let executor: Arc<dyn Executor> = executor;

    let (event_bus, mut events) = tokio::sync::mpsc::channel(100);
    let loop_executor = Arc::clone(&executor);
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                AgentEvent::CmdDeploy { request, responder } => {
                    let finish = Arc::clone(&loop_executor).begin_deploy(request).await;
                    tokio::spawn(async move {
                        let _ = responder.send(finish.await);
                    });
                }
                AgentEvent::CmdStop {
                    workload_id,
                    responder,
                } => {
                    let result = loop_executor
                        .stop(&workload_id)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = responder.send(result);
                }
                _ => {}
            }
        }
    });

    // The lease pass of agent-cli's main, as it runs every 15 seconds: the lost VMs are looked at
    // again, then the VMs past their lease_end are stopped (a copy: see the proof's report).
    let lease_executor = Arc::clone(&vm_for_lease);
    tokio::spawn(async move {
        loop {
            if let Err(error) = lease_executor.recheck_lost().await {
                warn!(%error, "could not look again at the lost VMs");
            }
            if let Err(error) = lease_executor
                .enforce_lease_expiry(std::time::SystemTime::now())
                .await
            {
                warn!(%error, "VM lease-expiry enforcement pass failed");
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });

    let identity_dir = tempfile::tempdir().expect("identity dir");
    let identity = agent_core::identity::Ed25519IdentityManager::generate(
        identity_dir.path().join("identity.key"),
    )
    .expect("identity");
    // ADR-044 Amendment 8: an Agent in chain_mode off takes no new workload, so the proof child
    // runs in verify, which takes work and needs no chain for a deploy.
    let mut config = AgentConfig::default();
    config.chain.chain_mode = agent_core::ChainMode::Verify;
    let server = AgentGrpcServer {
        config,
        event_bus,
        identity_manager: Arc::new(identity),
        inventory_manager: Arc::new(agent_inventory::InventoryManager::new()),
        executor,
        bandwidth_rate_limiter: agent_api::BandwidthRateLimiter::new(),
        disconnect_state: agent_core::disconnect::DisconnectState::new(),
        chain: None,
        confirmations: None,
        local_state: state,
        provider_events: None,
        pinned_portals: None,
    };
    let service =
        agent_api::proto::provider_agent_service_server::ProviderAgentServiceServer::new(server);
    let terminate = async {
        let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        signal.recv().await;
    };
    tonic::transport::Server::builder()
        .add_service(service)
        .serve_with_shutdown(address, terminate)
        .await
        .expect("serve");
    // Returning drops the executor. A VM it recorded keeps running: its child is not killed on drop.
}

/// The Agent process started for the proof, stopped and reaped when the proof ends (also on a
/// failed assertion). A SIGKILL the proof sends bypasses this, as it should.
struct AgentProcess(Option<std::process::Child>);

impl AgentProcess {
    fn start(address: SocketAddr, state_dir: &Path) -> Self {
        let child = Command::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--ignored",
                "--exact",
                "vm::agent_path_proof::agent_process_for_the_proof",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(AGENT_ADDR_ENV, address.to_string())
            .env(AGENT_STATE_ENV, state_dir)
            .spawn()
            .expect("start an Agent process");
        Self(Some(child))
    }

    fn kill(&mut self) {
        let mut child = self.0.take().expect("a running Agent");
        child.kill().expect("SIGKILL the Agent");
        child.wait().expect("reap the Agent");
    }

    /// SIGTERM: a clean stop of the Agent. Waits for its exit and fails if it does not come.
    fn terminate(&mut self) {
        let mut child = self.0.take().expect("a running Agent");
        // SAFETY: plain kill(2) on a child this test started.
        let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        assert_eq!(sent, 0, "SIGTERM the Agent");
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.try_wait().expect("the Agent's status") {
                assert!(status.success(), "the Agent exited with {status}");
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the Agent did not exit on SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for AgentProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A gRPC client to the proof's Agent, once it listens.
async fn agent_client(
    address: SocketAddr,
) -> agent_api::proto::provider_agent_service_client::ProviderAgentServiceClient<
    tonic::transport::Channel,
> {
    let url = format!("http://{address}");
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match agent_api::proto::provider_agent_service_client::ProviderAgentServiceClient::connect(
            url.clone(),
        )
        .await
        {
            Ok(client) => return client,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the Agent never listened: {error}"
                );
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
}

fn free_loopback_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("its address")
}

/// Step 2 of the VM proof, on the Agent path: the Agent is a real process that serves gRPC. A VM
/// is deployed through gRPC and reached. The Agent is killed with SIGKILL and started again: the
/// same VMM serves. The Agent gets SIGTERM while the VM runs, and the VM still serves. A new
/// Agent finds the VM. StopWorkload then leaves nothing behind.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, KVM, cloud-hypervisor, firmware, an isolation table and the proof image: run by the boot-proof workflow"]
async fn the_agent_process_serves_a_vm_over_grpc_through_kill_and_term() {
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let subnet_text = required("OPENINFRA_AGENT_VM_SUBNET");
    let subnet = network::VmSubnet::parse(&subnet_text, 2).expect("the subnet");
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");
    let id_range = required("OPENINFRA_AGENT_VM_ID_RANGE");
    let uid_start: u32 = id_range
        .split('-')
        .next()
        .and_then(|start| start.parse().ok())
        .expect("the uid range start");
    let state_dir = tempfile::tempdir().expect("state dir");
    let address = free_loopback_address();
    let id = "5f0c2a10-0000-4000-8000-00000000000e";

    // 1. Start the Agent and deploy through gRPC.
    let mut first = AgentProcess::start(address, state_dir.path());
    let mut client = agent_client(address).await;
    let lease_end = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 3600;
    let response = client
        .deploy(agent_api::proto::DeployRequest {
            workload_id: id.to_string(),
            lease_id: id.to_string(),
            limits: Some(agent_api::proto::ResourceLimits {
                cpu_cores: 1.0,
                memory_mb: 512,
                ..Default::default()
            }),
            lease_end: Some(prost_types::Timestamp {
                seconds: lease_end,
                nanos: 0,
            }),
            runtime: agent_api::proto::Runtime::Vm as i32,
            vm: Some(agent_api::proto::VmSpec {
                vm_image_url: "https://images.invalid/proof.qcow2".to_string(),
                vm_image_sha256: sha256.clone(),
            }),
            ..Default::default()
        })
        .await
        .expect("the deploy RPC")
        .into_inner();
    assert!(
        response.success,
        "the deploy was refused: {}",
        response.error
    );
    let slot = slot_of(&sockets, id);
    let guest = SocketAddr::from((guest_address(&subnet, slot), GUEST_PORT));
    wait_until("the guest's HTTP answer", BOOT_TIMEOUT, || {
        http_get(guest).is_some_and(|body| body.contains(SERVED))
    });
    let vmm = vmm_pid(&sockets, id).expect("the VMM process");
    let problems = vmm_proc_problems(vmm, uid_start + slot);
    assert!(problems.is_empty(), "the VMM is not confined: {problems:?}");
    eprintln!("proof: deployed through gRPC; VMM {vmm} confined; guest serves");

    // 2. SIGKILL the Agent. The VM keeps running and still serves.
    first.kill();
    assert_eq!(
        vmm_pid(&sockets, id),
        Some(vmm),
        "the VM survives a SIGKILL of the Agent"
    );
    assert!(http_get(guest).is_some_and(|body| body.contains(SERVED)));
    eprintln!("proof: after SIGKILL the same VMM {vmm} still serves");

    // 3. A new Agent starts and finds the VM. It serves, and it is the same process.
    let mut second = AgentProcess::start(address, state_dir.path());
    // Waits until the new Agent listens; the VM itself is checked by its process and its guest.
    agent_client(address).await;
    assert_eq!(
        vmm_pid(&sockets, id),
        Some(vmm),
        "the new Agent keeps the same VM"
    );
    wait_until("the guest after the new Agent starts", BOOT_TIMEOUT, || {
        http_get(guest).is_some_and(|body| body.contains(SERVED))
    });
    eprintln!("proof: a new Agent found VMM {vmm} and it serves");

    // 4. SIGTERM the Agent while the VM runs. The VM keeps serving after the Agent exits.
    second.terminate();
    assert_eq!(
        vmm_pid(&sockets, id),
        Some(vmm),
        "the VM survives a clean stop of the Agent"
    );
    assert!(http_get(guest).is_some_and(|body| body.contains(SERVED)));
    eprintln!("proof: after SIGTERM the VM {vmm} still serves");

    // 5. A third Agent finds the VM again, then StopWorkload stops it and leaves nothing behind.
    let mut third = AgentProcess::start(address, state_dir.path());
    let mut client2 = agent_client(address).await;
    assert_eq!(
        vmm_pid(&sockets, id),
        Some(vmm),
        "the third Agent finds the same VM"
    );
    let stop = client2
        .stop(agent_api::proto::StopRequest {
            workload_id: id.to_string(),
            ..Default::default()
        })
        .await
        .expect("the stop RPC")
        .into_inner();
    assert!(stop.success, "the stop was refused: {}", stop.error);
    let left = traces_left(&sockets, id, slot, &key_of(id));
    assert!(left.is_empty(), "after StopWorkload: {left:?}");
    eprintln!("proof: StopWorkload left nothing behind");
    third.terminate();
    drop(client);
    drop(client2);
}

/// Step 2 of the VM proof, (d): a VM whose lease ends is stopped by the Agent's own lease pass,
/// and nothing is left behind. The Agent is a real process (as in the test above).
/// (uid): a slot whose uid still runs a process this Agent does not know is not given out.
/// The process stands in for a VM left on disk by an Agent with other settings.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, KVM, cloud-hypervisor, firmware, an isolation table and the proof image: run by the boot-proof workflow"]
async fn a_slot_whose_uid_runs_an_unknown_process_is_not_given_out() {
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");
    let state_dir = tempfile::tempdir().expect("state dir");
    let state = Arc::new(LocalState::open(state_dir.path()).expect("state"));
    // The first slot of the range is the first uid of the range.
    let range_start: u32 = required("OPENINFRA_AGENT_VM_ID_RANGE")
        .split('-')
        .next()
        .expect("range start")
        .parse()
        .expect("range start is a number");
    let mut stranger = std::process::Command::new("setpriv")
        .args([
            &format!("--reuid={range_start}"),
            &format!("--regid={range_start}"),
            "--clear-groups",
            "sleep",
            "120",
        ])
        .spawn()
        .expect("a process of the slot's uid");
    std::thread::sleep(Duration::from_millis(300));

    let mut executor = VmExecutor::connect(state.clone(), proof_settings(&sockets), None)
        .await
        .expect("the VM backend starts");
    executor.image_fetcher = Arc::new(LocalImage {
        path: PathBuf::from(required("OPENINFRA_VM_PROOF_IMAGE")),
        sha256,
    });
    let id = "5f0c2a10-0000-4000-8000-000000000011";
    let refused = executor
        .deploy(request(id, &required("OPENINFRA_VM_PROOF_IMAGE_SHA256")))
        .await;
    let _ = stranger.kill();
    let _ = stranger.wait();
    let message = match refused {
        Err(error) => error.to_string(),
        Ok(handle) => panic!("a slot with a running process of its uid was given out: {handle}"),
    };
    assert!(message.contains("still runs processes"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, KVM, cloud-hypervisor, firmware, an isolation table and the proof image: run by the boot-proof workflow"]
async fn a_vm_is_stopped_when_its_lease_ends() {
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let subnet_text = required("OPENINFRA_AGENT_VM_SUBNET");
    let subnet = network::VmSubnet::parse(&subnet_text, 2).expect("the subnet");
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");
    let state_dir = tempfile::tempdir().expect("state dir");
    let address = free_loopback_address();
    let id = "5f0c2a10-0000-4000-8000-00000000000f";

    let mut agent = AgentProcess::start(address, state_dir.path());
    let mut client = agent_client(address).await;
    // Long enough for the VM to boot and be reached, short enough for the proof.
    let lease_end = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 150;
    let response = client
        .deploy(agent_api::proto::DeployRequest {
            workload_id: id.to_string(),
            lease_id: id.to_string(),
            limits: Some(agent_api::proto::ResourceLimits {
                cpu_cores: 1.0,
                memory_mb: 512,
                ..Default::default()
            }),
            lease_end: Some(prost_types::Timestamp {
                seconds: lease_end,
                nanos: 0,
            }),
            runtime: agent_api::proto::Runtime::Vm as i32,
            vm: Some(agent_api::proto::VmSpec {
                vm_image_url: "https://images.invalid/proof.qcow2".to_string(),
                vm_image_sha256: sha256,
            }),
            ..Default::default()
        })
        .await
        .expect("the deploy RPC")
        .into_inner();
    assert!(
        response.success,
        "the deploy was refused: {}",
        response.error
    );
    let slot = slot_of(&sockets, id);
    let guest = SocketAddr::from((guest_address(&subnet, slot), GUEST_PORT));
    wait_until("the guest's HTTP answer", BOOT_TIMEOUT, || {
        http_get(guest).is_some_and(|body| body.contains(SERVED))
    });
    let vmm = vmm_pid(&sockets, id).expect("the VMM process");
    eprintln!("proof: VMM {vmm} serves; its lease ends in about two minutes");

    // The lease pass stops it once lease_end has passed. Nothing is left behind.
    wait_until(
        "the lease pass stops the VM and leaves nothing",
        BOOT_TIMEOUT,
        || {
            vmm_pid(&sockets, id).is_none()
                && traces_left(&sockets, id, slot, &key_of(id)).is_empty()
        },
    );
    assert!(!http_get(guest).is_some_and(|body| body.contains(SERVED)));
    eprintln!("proof: the lease ended; VMM {vmm} is gone and nothing is left behind");
    agent.terminate();
    drop(client);
}

/// Reloads the isolation table as the Agent loads it: the uid rule for the VMMs, the resolvers
/// of this host, and the given operator ranges. The probe's control uses it, and the workflow's
/// own load is the same call without ranges.
fn load_isolation_table(allow: &[crate::isolation::Cidr], id_range: (u32, u32)) {
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let dns = crate::isolation::resolvers(&resolv);
    // The shared table as network-policy loads it, then this range's VM table as the Agent does.
    let script = crate::isolation::ruleset(allow, &dns)
        + &crate::isolation::vm_table_script(id_range.0, id_range.1);
    let file = tempfile::NamedTempFile::new().expect("a ruleset file");
    std::fs::write(file.path(), &script).expect("write the ruleset");
    let status = Command::new("nft")
        .arg("-f")
        .arg(file.path())
        .status()
        .expect("run nft");
    assert!(status.success(), "loading the isolation table failed");
}

/// The isolation probe of one guest: starts a VM, waits for its probe line, stops the VM, and
/// returns the line.
async fn probe_a_fresh_guest(
    executor: &VmExecutor,
    sockets: &Path,
    sha256: &str,
    workload_id: &str,
) -> String {
    executor
        .deploy(request(workload_id, sha256))
        .await
        .expect("deploy the probe guest");
    let serial = sockets.join(key_of(workload_id)).join("api.serial.log");
    let deadline = Instant::now() + BOOT_TIMEOUT;
    let line = loop {
        if let Some(line) = isolation_line(&serial) {
            break line;
        }
        assert!(
            Instant::now() < deadline,
            "the probe result never reached the serial log\n{}",
            serial_tail(sockets, workload_id)
        );
        std::thread::sleep(Duration::from_secs(2));
    };
    let slot = slot_of(sockets, workload_id);
    executor
        .stop(workload_id)
        .await
        .expect("stop the probe guest");
    let left = traces_left(sockets, workload_id, slot, &key_of(workload_id));
    assert!(left.is_empty(), "after the probe: {left:?}");
    line
}

/// The control of the isolation probe (ADR-079 amendment 1, item 4): the same probe, against the
/// Agent's own host listener, is refused with the rule loaded as the workflow loads it, reached
/// with the rule's gateway range allowed, and refused again once that range is removed. So the
/// rule, and nothing else, is what stops the traffic. The table is restored when the proof ends.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, KVM, cloud-hypervisor, firmware, an isolation table and the proof image: run by the boot-proof workflow"]
async fn the_isolation_probe_is_refused_without_its_rule_and_reached_with_it() {
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let subnet_text = required("OPENINFRA_AGENT_VM_SUBNET");
    let subnet = network::VmSubnet::parse(&subnet_text, 2).expect("the subnet");
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");
    let id_range_text = required("OPENINFRA_AGENT_VM_ID_RANGE");
    let (uid_first, uid_last) = id_range_text
        .split_once('-')
        .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
        .expect("the uid range");

    let state_dir = tempfile::tempdir().expect("state dir");
    let state = Arc::new(LocalState::open(state_dir.path()).expect("state"));
    let mut executor = VmExecutor::connect(state, proof_settings(&sockets), None)
        .await
        .expect("the VM backend starts");
    executor.image_fetcher = Arc::new(LocalImage {
        path: PathBuf::from(required("OPENINFRA_VM_PROOF_IMAGE")),
        sha256: sha256.clone(),
    });
    // The probe's target: the Agent's own listener on the host, which the rule governs.
    let _host_listener = TcpListener::bind(("0.0.0.0", HOST_PORT)).expect("host listener");

    // The first slot is the one the probe guests take, since each one stops before the next starts.
    let gateway = subnet.addresses_for(0).expect("slot 0").gateway;
    let allow: Vec<crate::isolation::Cidr> =
        vec![format!("{gateway}/32").parse().expect("a range")];

    // Restores the table the workflow loads, even when an assertion fails.
    struct Restore<'a>(&'a [crate::isolation::Cidr], (u32, u32));
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            load_isolation_table(self.0, self.1);
        }
    }
    let _restore = Restore(&[], (uid_first, uid_last));

    // A. The rule as the workflow loads it: the probe is refused.
    load_isolation_table(&[], (uid_first, uid_last));
    let refused = probe_a_fresh_guest(
        &executor,
        &sockets,
        &sha256,
        "5f0c2a10-0000-4000-8000-000000000010",
    )
    .await;
    eprintln!("proof: {refused}");
    assert!(
        refused.contains(&format!("host_{HOST_PORT}=blocked")),
        "without the rule the host was reached: {refused}"
    );

    // B. The gateway's range allowed: the same probe reaches the host listener.
    load_isolation_table(&allow, (uid_first, uid_last));
    let reached = probe_a_fresh_guest(
        &executor,
        &sockets,
        &sha256,
        "5f0c2a10-0000-4000-8000-000000000011",
    )
    .await;
    eprintln!("proof: {reached}");
    assert!(
        reached.contains(&format!("host_{HOST_PORT}=open")),
        "with the rule the host was not reached: {reached}"
    );

    // C. The range removed again: refused again.
    load_isolation_table(&[], (uid_first, uid_last));
    let refused_again = probe_a_fresh_guest(
        &executor,
        &sockets,
        &sha256,
        "5f0c2a10-0000-4000-8000-000000000012",
    )
    .await;
    eprintln!("proof: {refused_again}");
    assert!(
        refused_again.contains(&format!("host_{HOST_PORT}=blocked")),
        "with the rule removed the host was reached: {refused_again}"
    );
    eprintln!("proof: the probe is refused, reached and refused again: the rule is what stops it");
}

/// Whether `nft` lists the named table (the table is loaded).
fn table_is_loaded(name: &str) -> bool {
    succeeds("nft", &["list", "table", "inet", name])
}

/// A flush of the rules while a VM runs (a firewall reload does this): the Agent loads the table
/// and the VM's guard tables again on the next lease pass, the VM keeps running, and no VM is shut
/// down. Reachability of the provider's network is the probe's row, which the flush does not change.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, KVM, cloud-hypervisor, firmware, an isolation table and the proof image: run by the boot-proof workflow"]
async fn a_flushed_table_is_loaded_again_while_the_vm_runs() {
    let sockets = PathBuf::from(required("OPENINFRA_VM_PROOF_SOCKETS_DIR"));
    let subnet_text = required("OPENINFRA_AGENT_VM_SUBNET");
    let subnet = network::VmSubnet::parse(&subnet_text, 2).expect("the subnet");
    let sha256 = required("OPENINFRA_VM_PROOF_IMAGE_SHA256");
    let id_range_text = required("OPENINFRA_AGENT_VM_ID_RANGE");
    let (uid_first, uid_last) = id_range_text
        .split_once('-')
        .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
        .expect("the uid range");
    let ids = ids::IdRange {
        start: uid_first,
        end: uid_last,
    };

    let state_dir = tempfile::tempdir().expect("state dir");
    let state = Arc::new(LocalState::open(state_dir.path()).expect("state"));
    let mut executor = VmExecutor::connect(state, proof_settings(&sockets), None)
        .await
        .expect("the VM backend starts");
    executor.image_fetcher = Arc::new(LocalImage {
        path: PathBuf::from(required("OPENINFRA_VM_PROOF_IMAGE")),
        sha256: sha256.clone(),
    });

    // The table as `network-policy apply` loads it, and the list it saved.
    let allow: Vec<crate::isolation::Cidr> = Vec::new();
    load_isolation_table(&allow, (uid_first, uid_last));
    executor.isolation = Some(IsolationWatch {
        runner: Arc::new(crate::rate_limit::SystemCommandRunner),
        ids,
        subnet,
        missing_passes: std::sync::atomic::AtomicU32::new(0),
        unanswered_passes: std::sync::atomic::AtomicU32::new(0),
        guard_passes: std::sync::Mutex::new(std::collections::HashMap::new()),
    });

    let id = "5f0c2a10-0000-4000-8000-000000000010";
    executor
        .deploy(request(id, &sha256))
        .await
        .expect("deploy the VM");
    let slot = slot_of(&sockets, id);
    let (vm_table, _) = super::firewall::guard_tables(slot);
    wait_until("the VMM runs", BOOT_TIMEOUT, || {
        vmm_pid(&sockets, id).is_some()
    });
    let vmm = vmm_pid(&sockets, id).expect("the VMM process");
    assert!(table_is_loaded(crate::isolation::TABLE_NAME));
    assert!(
        table_is_loaded(&vm_table),
        "the VM's guard table is loaded before the flush"
    );

    // The flush, as a firewall reload does it: every table goes, the VM's guard too.
    assert!(succeeds("nft", &["flush", "ruleset"]), "the flush");
    assert!(!table_is_loaded(crate::isolation::TABLE_NAME));
    assert!(!table_is_loaded(&vm_table));

    // One lease pass later: the Agent loads its own VM table again in the same pass; the shared table
    // is the watcher's to load (the Agent does not load it), so it stays absent until the watcher runs.
    // The VMM is the same process, and nothing was stopped.
    executor
        .watch_isolation()
        .await
        .expect("the lease pass looks at the table");
    assert!(
        !table_is_loaded(crate::isolation::TABLE_NAME),
        "the Agent does not load the shared table: that is the watcher's"
    );
    assert!(
        table_is_loaded(&vm_table),
        "the VM's guard table is loaded again in the same pass"
    );
    // The watcher loads the shared table again, as network-policy apply does.
    load_isolation_table(&[], (uid_first, uid_last));
    assert!(
        table_is_loaded(crate::isolation::TABLE_NAME),
        "the watcher loads the shared table again"
    );
    assert_eq!(
        vmm_pid(&sockets, id),
        Some(vmm),
        "the VM still runs under the same VMM"
    );
    eprintln!("proof: after a flush, the table and VM {vm_table} are back; VMM {vmm} still runs");

    // Reachability after the reload, with a positive control: the saved list is empty, so a fresh
    // guest must be refused by the host's own listener; the same guest, with the gateways of the
    // first slots on the allow list, must reach it. A dead network would fail the first check
    // only, so the control is what makes the refusal mean something.
    let _host_listener = TcpListener::bind(("0.0.0.0", HOST_PORT)).expect("host listener");
    let gateways: Vec<crate::isolation::Cidr> = (0..4)
        .map(|slot| {
            let gateway = subnet.addresses_for(slot).expect("slot").gateway;
            format!("{gateway}/32").parse().expect("a range")
        })
        .collect();
    let after_reload = probe_a_fresh_guest(
        &executor,
        &sockets,
        &sha256,
        "5f0c2a10-0000-4000-8000-000000000012",
    )
    .await;
    eprintln!("proof: after the reload, {after_reload}");
    assert!(
        after_reload.contains(&format!("host_{HOST_PORT}=blocked")),
        "after a flush and reload the host was reached: {after_reload}"
    );
    load_isolation_table(&gateways, (uid_first, uid_last));
    let control = probe_a_fresh_guest(
        &executor,
        &sockets,
        &sha256,
        "5f0c2a10-0000-4000-8000-000000000013",
    )
    .await;
    eprintln!("proof: control after the reload, {control}");
    assert!(
        control.contains(&format!("host_{HOST_PORT}=open")),
        "the same guest did not reach the allowed listener after the reload: {control}"
    );
    load_isolation_table(&[], (uid_first, uid_last));

    executor.stop(id).await.expect("stop the VM");
    let left = traces_left(&sockets, id, slot, &key_of(id));
    assert!(left.is_empty(), "after the stop: {left:?}");
}
