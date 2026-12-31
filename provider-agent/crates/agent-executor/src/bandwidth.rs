//! ADR-025 §2: per-workload cumulative network counters.
//!
//! A container's counters come from the container engine's stats answer
//! ([`network_counters`]): billing, the heartbeat and the tenant metrics all
//! read them there, and nowhere else. A VM's come from its tap device
//! ([`read_bandwidth_for_interface`]).
//!
//! `resolve_veth_name` names a container's host-side interface for
//! `rate_limit.rs` and `security_group.rs`. No counter is read through it: it
//! looks into the container's `/proc`, which an Agent that is not root may not do.

use crate::ExecutorError;
use bollard::container::NetworkStats;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// One workload's cumulative ingress/egress byte counters and the moment
/// its container (and therefore its counters) started. Cumulative since
/// container start, never a delta -- matching WorkloadBandwidthUsage's
/// proto doc comment: the Control Plane computes deltas across
/// successive heartbeats itself, so a dropped heartbeat cannot be used
/// to hide a window's usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadBandwidth {
    pub ingress_bytes_total: u64,
    pub egress_bytes_total: u64,
    pub window_started_at: SystemTime,
}

/// The interface of a container that is counted: the one Docker gives it on
/// the workload network.
const COUNTED_INTERFACE: &str = "eth0";

/// A container's cumulative network counters, from its own point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkCounters {
    pub ingress_bytes_total: u64,
    pub egress_bytes_total: u64,
}

/// The network counters in one stats answer: `eth0` alone, never a sum, so that
/// a network attached later is not billed. `None` when the answer has no such
/// interface: that is no reading, never zero bytes.
pub(crate) fn network_counters(
    networks: Option<&HashMap<String, NetworkStats>>,
) -> Option<NetworkCounters> {
    let eth0 = networks?.get(COUNTED_INTERFACE)?;
    Some(NetworkCounters {
        ingress_bytes_total: eth0.rx_bytes,
        egress_bytes_total: eth0.tx_bytes,
    })
}

/// Reads the byte counters of a host-side interface from under `sys_root` (`/`
/// in production; a test points it at a fake tree). ADR-033 §5's tap-device
/// path (`vm::tap`) calls this: a VM's tap device name is chosen by this Agent
/// itself at creation time.
///
/// The directions are the workload's, and the host's end of the link mirrors
/// them: what the guest's virtio-net transmits arrives at the host as the
/// tap's `rx_bytes`. So `rx_bytes` is the workload's egress and `tx_bytes` is
/// its ingress.
pub(crate) fn read_bandwidth_for_interface(
    sys_root: &Path,
    iface: &str,
    window_started_at: SystemTime,
) -> Result<WorkloadBandwidth, ExecutorError> {
    let ingress_bytes_total = read_counter(sys_root, iface, "tx_bytes")?;
    let egress_bytes_total = read_counter(sys_root, iface, "rx_bytes")?;
    Ok(WorkloadBandwidth {
        ingress_bytes_total,
        egress_bytes_total,
        window_started_at,
    })
}

/// Names the host-side veth paired with `container_pid`'s `eth0`, by
/// matching `eth0`'s `iflink` (the ifindex of its veth peer) against the
/// host's own `/sys/class/net/*/ifindex`.
///
/// `eth0`'s `iflink` is read through the container's own network-
/// namespace view of sysfs via `/proc/<pid>/root/sys/class/net/eth0/
/// iflink` -- no `CAP_SYS_ADMIN` `setns` call needed, because a sysfs
/// mount is bound to whichever network namespace was active when it was
/// mounted (at container start, inside the container's own namespace),
/// and traversing to it via `/proc/<pid>/root` reads that same mount,
/// not the host's. This is the same technique `nsenter -t <pid> -n cat
/// /sys/class/net/eth0/iflink` and `ip link` use internally.
///
/// What is mounted in the container is partly the image's choice, so the file is
/// read only if the kernel wrote it: see [`open_container_iflink`].
pub(crate) fn resolve_veth_name(
    sys_root: &Path,
    container_pid: i64,
) -> Result<String, ExecutorError> {
    let iflink_path = sys_root
        .join("proc")
        .join(container_pid.to_string())
        .join("root/sys/class/net/eth0/iflink");
    // A test's tree of ordinary files is not under the real root.
    let iflink = if sys_root == Path::new("/") {
        let contents = open_container_iflink(container_pid).and_then(read_regular);
        parse_u64(&iflink_path, contents)?
    } else {
        read_u64(&iflink_path)?
    };

    let net_class_dir = sys_root.join("sys/class/net");
    let entries = fs::read_dir(&net_class_dir).map_err(|error| {
        ExecutorError::Engine(format!("read {}: {error}", net_class_dir.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| ExecutorError::Engine(error.to_string()))?;
        let ifindex_path = entry.path().join("ifindex");
        let Ok(ifindex) = read_u64(&ifindex_path) else {
            // Not every /sys/class/net entry is guaranteed readable at the
            // instant this scans (interfaces can appear/disappear), and a
            // decoy/irrelevant interface is expected, not an error --
            // only "no interface matched at all" (below the loop) is.
            continue;
        };
        if ifindex == iflink {
            return entry.file_name().into_string().map_err(|_| {
                ExecutorError::Engine("veth interface name is not valid UTF-8".to_string())
            });
        }
    }
    Err(ExecutorError::Engine(format!(
        "no host interface matches iflink {iflink} for container pid {container_pid}"
    )))
}

fn read_counter(sys_root: &Path, iface: &str, stat: &str) -> Result<u64, ExecutorError> {
    let path: PathBuf = sys_root
        .join("sys/class/net")
        .join(iface)
        .join("statistics")
        .join(stat);
    read_u64(&path)
}

/// More than any decimal u64 and its newline.
const MAX_COUNTER_BYTES: u64 = 32;

/// Opens the `iflink` of the container's `eth0`, on the sysfs Docker mounted at
/// `/sys` and nowhere else: `/sys` is not a symlink and is a sysfs, and nothing is
/// mounted over a directory on the way.
///
/// The path is the interface's own directory, not `class/net/eth0`: that one is a symlink with `..` in
/// it, for which `openat2` may answer `EAGAIN` (see its manual page).
fn open_container_iflink(container_pid: i64) -> std::io::Result<fs::File> {
    let root = fs::File::open(format!("/proc/{container_pid}/root"))?;
    let sys = open_beneath(
        &root,
        c"sys",
        libc::O_PATH | libc::O_DIRECTORY,
        libc::RESOLVE_NO_SYMLINKS,
    )?;
    // SAFETY: `statfs` is plain data, and `fstatfs` fills it for an open descriptor.
    let mut about: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(sys.as_raw_fd(), &mut about) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if about.f_type != libc::SYSFS_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the container's /sys is not a sysfs",
        ));
    }
    open_beneath(
        &sys,
        c"devices/virtual/net/eth0/iflink",
        libc::O_RDONLY | libc::O_NONBLOCK,
        libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS,
    )
}

/// `openat2` that never leaves `directory`, by `..`, a symlink or a magic link.
fn open_beneath(
    directory: &fs::File,
    path: &std::ffi::CStr,
    flags: libc::c_int,
    resolve: u64,
) -> std::io::Result<fs::File> {
    // SAFETY: `open_how` is plain data, for which zero is the default.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | resolve;
    // SAFETY: the descriptor, the string and `how` live through the call.
    let opened = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            directory.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if opened < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the kernel just gave this descriptor, and nothing else owns it.
    Ok(unsafe { fs::File::from_raw_fd(opened as RawFd) })
}

/// Opens one sysfs file, never through a final symlink.
fn open_nofollow(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Reads one sysfs file: a small regular file.
fn read_regular(file: fs::File) -> std::io::Result<String> {
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut contents = String::new();
    file.take(MAX_COUNTER_BYTES).read_to_string(&mut contents)?;
    Ok(contents)
}

fn read_u64(path: &Path) -> Result<u64, ExecutorError> {
    parse_u64(path, open_nofollow(path).and_then(read_regular))
}

fn parse_u64(path: &Path, contents: std::io::Result<String>) -> Result<u64, ExecutorError> {
    contents
        .map_err(|error| ExecutorError::Engine(format!("read {}: {error}", path.display())))?
        .trim()
        .parse::<u64>()
        .map_err(|error| ExecutorError::Engine(format!("parse {}: {error}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(path, contents).expect("write fixture file");
    }

    fn sent_and_received(tx_bytes: u64, rx_bytes: u64) -> NetworkStats {
        NetworkStats {
            rx_dropped: 0,
            rx_bytes,
            rx_errors: 0,
            tx_packets: 0,
            tx_dropped: 0,
            rx_packets: 0,
            tx_errors: 0,
            tx_bytes,
        }
    }

    #[test]
    fn egress_is_what_eth0_sent_and_never_a_sum_over_interfaces() {
        let networks = HashMap::from([
            ("eth0".to_string(), sent_and_received(1024, 2048)),
            ("eth1".to_string(), sent_and_received(7, 9)),
        ]);
        assert_eq!(
            network_counters(Some(&networks)),
            Some(NetworkCounters {
                ingress_bytes_total: 2048,
                egress_bytes_total: 1024,
            })
        );
    }

    #[test]
    fn an_answer_without_eth0_is_no_reading_and_never_zero() {
        let other = HashMap::from([("eth1".to_string(), sent_and_received(7, 9))]);
        assert_eq!(network_counters(None), None);
        assert_eq!(network_counters(Some(&HashMap::new())), None);
        assert_eq!(network_counters(Some(&other)), None);
    }

    /// Needs root, `unshare`, `ip` and the right to mount. Without them it says why
    /// and returns; `OPENINFRA_REQUIRE_NETNS_TESTS=1` turns that skip into a failure.
    #[test]
    fn the_interface_is_read_from_the_containers_sysfs_and_nowhere_else() {
        use std::io::BufRead;
        struct Process(std::process::Child);
        impl Drop for Process {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        // A process with its own mounts and network, and `script` run in it.
        let start = |script: &str| {
            let script = format!(
                "set -e; mount -t sysfs sysfs /sys; ip link add eth0 type veth peer name peer0; \
                 {script}; echo ready; exec sleep 60"
            );
            let mut process = Process(
                std::process::Command::new("unshare")
                    .args(["--mount", "--net", "sh", "-c", &script])
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .ok()?,
            );
            let mut line = String::new();
            let output = process.0.stdout.take().expect("output");
            std::io::BufReader::new(output).read_line(&mut line).ok()?;
            (line == "ready\n").then_some(process)
        };
        let read = |process: &Process| {
            open_container_iflink(i64::from(process.0.id())).and_then(read_regular)
        };

        let Some(usual) = start("true") else {
            assert!(
                std::env::var_os("OPENINFRA_REQUIRE_NETNS_TESTS").is_none(),
                "this test must run here"
            );
            eprintln!("skipped: no namespace of its own for the test");
            return;
        };
        let peer: u64 = read(&usual).expect("eth0").trim().parse().expect("index");
        assert!(peer > 1, "the other end of the pair, not the loopback");

        // Files renamed elsewhere on the machine at the same moment change nothing.
        let directory = tempfile::tempdir().expect("temp dir");
        let (one, two) = (directory.path().join("one"), directory.path().join("two"));
        fs::write(&one, "").expect("file");
        let done = std::sync::atomic::AtomicBool::new(false);
        let failed = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = fs::rename(&one, &two).and_then(|()| fs::rename(&two, &one));
                }
            });
            let failed = (0..5000).filter(|_| read(&usual).is_err()).count();
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            failed
        });
        assert_eq!(failed, 0, "reads that failed while files were renamed");

        let over_sys = "mount -t tmpfs tmpfs /sys; mkdir -p /sys/class/net/eth0; \
                        echo 1 > /sys/class/net/eth0/iflink";
        let net = "/sys/devices/virtual/net";
        let over_net = format!("mount -t tmpfs tmpfs {net}");
        for script in [
            over_sys.to_string(),
            format!("{over_net}; mkdir {net}/eth0; echo 1 > {net}/eth0/iflink"),
            format!("{over_net}; ln -s /sys/class/net/lo {net}/eth0"),
            format!("mount --bind {net}/lo {net}/eth0"),
            format!("mount --bind {net}/lo/iflink {net}/eth0/iflink"),
        ] {
            let process = start(&script).expect("the same process with other mounts");
            read(&process).expect_err(&script);
        }

        // What is mounted over the directory of links is never read.
        let over_links = start(
            "mount -t tmpfs tmpfs /sys/class/net; mkdir /sys/class/net/eth0; \
             echo 1 > /sys/class/net/eth0/iflink",
        )
        .expect("the same process with other links");
        let peer: u64 = read(&over_links)
            .expect("eth0")
            .trim()
            .parse()
            .expect("index");
        assert!(peer > 1, "the kernel's answer, not the mounted one");
    }

    #[test]
    fn resolves_the_veth_by_matching_iflink() {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path();
        write(
            &root.join("proc/4242/root/sys/class/net/eth0/iflink"),
            "17\n",
        );
        write(&root.join("sys/class/net/veth-abc123/ifindex"), "17\n");
        // A decoy host interface with a different ifindex must not match.
        write(&root.join("sys/class/net/eth0/ifindex"), "1\n");
        assert_eq!(resolve_veth_name(root, 4242).expect("veth"), "veth-abc123");
    }

    #[test]
    fn counters_are_read_only_from_small_regular_files() {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path();
        write(&root.join("value"), "17\n");
        std::os::unix::fs::symlink(root.join("value"), root.join("link")).expect("link");
        write(&root.join("long"), &"1".repeat(4096));

        assert_eq!(read_u64(&root.join("value")).expect("value"), 17);
        assert!(read_u64(&root.join("link")).is_err());
        assert!(read_u64(&root.join("long")).is_err());
        assert!(read_u64(Path::new("/dev/zero")).is_err());
    }

    #[test]
    fn missing_iflink_file_is_a_clear_error_not_a_panic() {
        let directory = tempfile::tempdir().expect("temp dir");
        assert!(resolve_veth_name(directory.path(), 9999).is_err());
    }

    #[test]
    fn no_matching_host_interface_is_a_clear_error() {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path();
        write(
            &root.join("proc/4242/root/sys/class/net/eth0/iflink"),
            "17\n",
        );
        // No /sys/class/net/*/ifindex entries at all exist under root, so
        // the scan must fail closed rather than default to some interface.
        assert!(resolve_veth_name(root, 4242).is_err());
    }

    #[test]
    fn unreadable_ifindex_entries_are_skipped_not_fatal() {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path();
        write(
            &root.join("proc/4242/root/sys/class/net/eth0/iflink"),
            "17\n",
        );
        // veth-broken has no ifindex file at all (simulating a transient
        // read failure/race) -- it must be skipped, not abort the whole
        // scan before the real match is reached.
        fs::create_dir_all(root.join("sys/class/net/veth-broken")).expect("create dir");
        write(&root.join("sys/class/net/veth-good/ifindex"), "17\n");
        assert_eq!(resolve_veth_name(root, 4242).expect("veth"), "veth-good");
    }

    #[test]
    fn read_bandwidth_for_interface_reads_counters_directly_by_name() {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path();
        write(
            &root.join("sys/class/net/oivmabcd1234/statistics/rx_bytes"),
            "111\n",
        );
        write(
            &root.join("sys/class/net/oivmabcd1234/statistics/tx_bytes"),
            "222\n",
        );

        let reading = read_bandwidth_for_interface(root, "oivmabcd1234", UNIX_EPOCH).expect("read");
        assert_eq!(
            reading.ingress_bytes_total, 222,
            "workload ingress must come from the tap's tx_bytes"
        );
        assert_eq!(
            reading.egress_bytes_total, 111,
            "workload egress must come from the tap's rx_bytes"
        );
        assert_eq!(reading.window_started_at, UNIX_EPOCH);
    }

    #[test]
    fn read_bandwidth_for_interface_is_a_clear_error_when_the_interface_is_missing() {
        let directory = tempfile::tempdir().expect("temp dir");
        assert!(
            read_bandwidth_for_interface(directory.path(), "oivmmissing1", UNIX_EPOCH).is_err()
        );
    }
}
