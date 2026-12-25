//! Host-side usage readings for a VM workload (ADR-078 follow-up).
//!
//! A VM is measured from the host only, never from what the guest reports:
//!
//! - CPU: the cloud-hypervisor process's own `utime + stime` from
//!   `/proc/<pid>/stat`.
//! - Network: the tap device's byte counters under `/sys/class/net/<tap>/statistics`.
//!   The tap's `rx_bytes` is what the guest sent, and its `tx_bytes` is what
//!   the guest received.
//!
//! The VMM is found again after an Agent restart by scanning `/proc` for a
//! process whose full command line names this VM's API socket and whose real
//! uid is the VM's uid. When more than one process fits, or none does, the
//! reading is `None` and the counter is left out rather than shown as zero.
//! The start time (field 22 of `stat`, in clock ticks) identifies the process:
//! a different start time means a restart, which the meter handles as a reset.

use std::fs;
use std::path::Path;

/// One host-side reading of a VM's VMM process and tap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmmReading {
    pub pid: u32,
    /// Process start time in clock ticks since boot (`/proc/<pid>/stat` field 22).
    pub start_ticks: u64,
    /// `utime + stime` of the VMM process, in clock ticks.
    pub cpu_ticks: u64,
}

/// The fields of `/proc/<pid>/stat` this module reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStat {
    pub cpu_ticks: u64,
    pub start_ticks: u64,
}

/// Parses `/proc/<pid>/stat`. The command name (field 2) may contain spaces
/// and parentheses, so the fields are read after its last `)`.
pub fn parse_proc_stat(stat: &str) -> Option<ProcStat> {
    let after_comm = &stat[stat.rfind(')')? + 1..];
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // Field 3 (state) is index 0, so field n is index n - 3.
    let utime: u64 = fields.get(14 - 3)?.parse().ok()?;
    let stime: u64 = fields.get(15 - 3)?.parse().ok()?;
    let start_ticks: u64 = fields.get(22 - 3)?.parse().ok()?;
    Some(ProcStat {
        cpu_ticks: utime.checked_add(stime)?,
        start_ticks,
    })
}

/// Clock ticks per second, from the kernel (`_SC_CLK_TCK`).
pub fn clock_ticks_per_second() -> Option<u64> {
    // SAFETY: sysconf takes no pointers and has no side effects on this process.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(hz).ok().filter(|hz| *hz > 0)
}

/// Converts clock ticks to nanoseconds of CPU time, with integer arithmetic.
pub fn ticks_to_nanos(ticks: u64, hz: u64) -> u128 {
    u128::from(ticks) * 1_000_000_000 / u128::from(hz)
}

/// The real uid from a `/proc/<pid>/status` file (`Uid:` line, first value).
fn status_real_uid(status: &str) -> Option<u32> {
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Finds the one VMM process for a VM: its command line names `socket` exactly
/// as one argument, and its real uid is `uid`. Returns `None` when no process
/// or more than one fits, so the caller leaves the counter out.
///
/// `proc_root` is `/proc` in production; tests pass a fake tree.
pub fn find_vmm(proc_root: &Path, socket: &str, uid: u32) -> Option<u32> {
    let entries = fs::read_dir(proc_root).ok()?;
    let mut found: Option<u32> = None;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        // A process that exits during the scan is simply not a match.
        let Ok(cmdline) = fs::read(dir.join("cmdline")) else {
            continue;
        };
        let names_socket = cmdline
            .split(|byte| *byte == 0)
            .any(|arg| arg == socket.as_bytes());
        if !names_socket {
            continue;
        }
        let Ok(status) = fs::read_to_string(dir.join("status")) else {
            continue;
        };
        if status_real_uid(&status) != Some(uid) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(pid);
    }
    found
}

/// Reads the VMM process's CPU ticks and start time, from `proc_root`.
pub fn read_vmm(proc_root: &Path, pid: u32) -> Option<VmmReading> {
    let stat = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let parsed = parse_proc_stat(&stat)?;
    Some(VmmReading {
        pid,
        start_ticks: parsed.start_ticks,
        cpu_ticks: parsed.cpu_ticks,
    })
}

/// The tap's cumulative byte counters: `(rx_bytes, tx_bytes)`, from the host's view.
pub fn read_tap_counters(sys_net: &Path, tap: &str) -> Option<(u64, u64)> {
    let statistics = sys_net.join(tap).join("statistics");
    let rx: u64 = fs::read_to_string(statistics.join("rx_bytes"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let tx: u64 = fs::read_to_string(statistics.join("tx_bytes"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some((rx, tx))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "4242 (cloud (hyper)visor) S 1 4242 4242 0 -1 4194560 100 0 0 0 \
        700 300 0 0 20 0 3 0 98765 123456 789 18446744073709551615";

    fn write(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn fake_proc(root: &Path, pid: u32, cmdline: &[&str], uid: u32) {
        let dir = root.join(pid.to_string());
        let mut bytes = Vec::new();
        for arg in cmdline {
            bytes.extend_from_slice(arg.as_bytes());
            bytes.push(0);
        }
        write_bytes(&dir.join("cmdline"), &bytes);
        write(
            &dir.join("status"),
            &format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        );
        write(&dir.join("stat"), &STAT.replace("4242", &pid.to_string()));
    }

    fn write_bytes(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn stat_is_read_after_a_command_name_with_spaces_and_parentheses() {
        let parsed = parse_proc_stat(STAT).expect("parsed");
        assert_eq!(parsed.cpu_ticks, 1000);
        assert_eq!(parsed.start_ticks, 98765);
    }

    #[test]
    fn a_truncated_stat_is_refused_not_read_as_zero() {
        assert_eq!(parse_proc_stat("4242 (x) S 1 2"), None);
        assert_eq!(parse_proc_stat("no closing paren"), None);
    }

    #[test]
    fn ticks_become_integer_nanoseconds() {
        assert_eq!(ticks_to_nanos(1000, 100), 10_000_000_000);
        assert_eq!(ticks_to_nanos(3, 100), 30_000_000);
    }

    #[test]
    fn the_vmm_is_found_by_its_full_socket_path_and_uid() {
        let root = tempfile::tempdir().unwrap();
        let socket = "/var/lib/oi/vm/abc/api.sock";
        fake_proc(
            root.path(),
            100,
            &["/usr/bin/cloud-hypervisor", "--api-socket", socket],
            61210,
        );
        fake_proc(
            root.path(),
            101,
            &[
                "/usr/bin/cloud-hypervisor",
                "--api-socket",
                "/var/lib/oi/vm/abcd/api.sock",
            ],
            61210,
        );
        fake_proc(
            root.path(),
            102,
            &["/usr/bin/cloud-hypervisor", "--api-socket", socket],
            1000,
        );
        assert_eq!(find_vmm(root.path(), socket, 61210), Some(100));
    }

    #[test]
    fn two_matching_processes_give_no_reading() {
        let root = tempfile::tempdir().unwrap();
        let socket = "/var/lib/oi/vm/abc/api.sock";
        fake_proc(root.path(), 100, &["ch", socket], 61210);
        fake_proc(root.path(), 101, &["ch", socket], 61210);
        assert_eq!(find_vmm(root.path(), socket, 61210), None);
    }

    #[test]
    fn no_matching_process_gives_no_reading() {
        let root = tempfile::tempdir().unwrap();
        fake_proc(root.path(), 100, &["ch", "/other.sock"], 61210);
        assert_eq!(
            find_vmm(root.path(), "/var/lib/oi/vm/abc/api.sock", 61210),
            None
        );
    }

    #[test]
    fn a_vmm_reading_carries_its_start_time_for_restart_detection() {
        let root = tempfile::tempdir().unwrap();
        fake_proc(root.path(), 100, &["ch"], 61210);
        let reading = read_vmm(root.path(), 100).expect("reading");
        assert_eq!(reading.cpu_ticks, 1000);
        assert_eq!(reading.start_ticks, 98765);
        assert_eq!(read_vmm(root.path(), 999), None);
    }

    #[test]
    fn tap_counters_are_read_from_the_host_statistics() {
        let sys = tempfile::tempdir().unwrap();
        write(
            &sys.path().join("oivm00000001/statistics/rx_bytes"),
            "4096\n",
        );
        write(
            &sys.path().join("oivm00000001/statistics/tx_bytes"),
            "2048\n",
        );
        assert_eq!(
            read_tap_counters(sys.path(), "oivm00000001"),
            Some((4096, 2048))
        );
        assert_eq!(read_tap_counters(sys.path(), "oivm00000002"), None);
    }
}
