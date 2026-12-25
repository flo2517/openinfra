//! `openinfra-agent network-policy` (ADR-079): prints or loads the workload
//! network policy. `apply` needs `CAP_NET_ADMIN` in the network namespace of
//! the Docker host, which the Agent itself does not have to hold.

use agent_executor::isolation::{self, Cidr};
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Comma-separated CIDRs opened to workloads, added to any `--allow`.
const ALLOW_ENV: &str = "OPENINFRA_WORKLOAD_ALLOW";

#[derive(clap::Subcommand)]
pub enum NetworkPolicyCommand {
    /// Write the nftables script to standard output.
    Print {
        /// Open this address range to workloads (repeatable).
        #[arg(long = "allow")]
        allow: Vec<Cidr>,
    },
    /// Load the policy with `nft`. Run it on the Docker host.
    Apply {
        /// Open this address range to workloads (repeatable).
        #[arg(long = "allow")]
        allow: Vec<Cidr>,
        /// Keep running and load it again every this many seconds, so a
        /// firewall reload does not leave the host without it.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        watch: Option<u64>,
    },
}

fn allowed(flags: Vec<Cidr>, env: Option<String>) -> Result<Vec<Cidr>> {
    let mut all = flags;
    for value in env.as_deref().unwrap_or_default().split(',') {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match value.parse() {
            Ok(cidr) => all.push(cidr),
            Err(error) => bail!("{ALLOW_ENV}: {error}"),
        }
    }
    Ok(all)
}

/// The VM range this Agent is configured for (OPENINFRA_AGENT_VM_ID_RANGE), or None when the host
/// has no VM range: compose passes the variable empty when no VM backend is set up.
fn configured_range() -> Result<Option<(u32, u32)>> {
    match std::env::var("OPENINFRA_AGENT_VM_ID_RANGE") {
        Ok(text) if !text.trim().is_empty() => {
            let range = agent_executor::vm::ids::IdRange::parse(&text)
                .with_context(|| format!("OPENINFRA_AGENT_VM_ID_RANGE: {text}"))?;
            Ok(Some((range.start, range.end)))
        }
        _ => Ok(None),
    }
}

/// Whether a process runs under a uid of `range` (its real, effective, saved or filesystem uid):
/// Some(true/false), or None when /proc cannot say. The VMM runs under the VM range's uids. Its
/// name is not used: the kernel keeps 15 characters of it, so a name search never finds it.
fn vmm_running(range: (u32, u32)) -> Option<bool> {
    for entry in std::fs::read_dir("/proc").ok()? {
        let entry = entry.ok()?;
        if !entry
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit())
        {
            continue;
        }
        match std::fs::read_to_string(entry.path().join("status")) {
            Ok(status) => {
                if counts_as_running(&status, range) {
                    return Some(true);
                }
            }
            // the process ended since the listing
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(false)
}

/// A VMM counts when its uid is in the range and it has not exited. A zombie (state Z, or X when
/// being torn down) keeps its uid but runs nothing: counting it would keep the table for as long
/// as nothing reaps it, which is for good in a container whose init does not reap.
fn counts_as_running(status: &str, range: (u32, u32)) -> bool {
    status_uid_in(status, range) && !status_has_exited(status)
}

/// Whether a /proc status says the whole process has exited: its state is zombie or dead and no other
/// thread is left. The state is the first thread's alone: when that thread has ended and others still
/// run, the kernel writes "Z (zombie)" for a live process. A missing or unreadable count is not an exit.
fn status_has_exited(status: &str) -> bool {
    let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name));
    let ended = field("State:")
        .is_some_and(|state| matches!(state.trim_start().chars().next(), Some('Z' | 'X')));
    let threads = field("Threads:").and_then(|count| count.trim().parse::<u32>().ok());
    ended && threads.is_some_and(|count| count <= 1)
}

/// Whether the `Uid:` line of a /proc status has a uid in `range`.
fn status_uid_in(status: &str, (first, last): (u32, u32)) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .is_some_and(|uids| {
            uids.split_whitespace()
                .filter_map(|uid| uid.parse::<u32>().ok())
                .any(|uid| (first..=last).contains(&uid))
        })
}

/// The `nft list tables` output, or Err when nft cannot list them.
fn list_tables() -> Result<String> {
    let output = Command::new("nft")
        .args(["list", "tables"])
        .output()
        .context("run nft (is nftables installed?)")?;
    if !output.status.success() {
        bail!(
            "nft cannot list the tables: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Removes this host's VM table for the configured range when VMs are off and no process runs under
/// that range. Other ranges' tables (other Agents of the host) and the guard tables are kept. With
/// no configured range, or when it cannot be told whether a VMM runs, nothing is removed.
pub fn remove_vm_tables_if_none_runs() -> Result<usize> {
    let Some(range) = configured_range()? else {
        return Ok(0);
    };
    if vmm_running(range) != Some(false) {
        return Ok(0);
    }
    let name = isolation::vm_table_name(range.0, range.1);
    if !isolation::table_in(&list_tables()?, &name) {
        return Ok(0);
    }
    let status = Command::new("nft")
        .args(["delete", "table", "inet", &name])
        .status()
        .with_context(|| format!("delete the VM table {name}"))?;
    if !status.success() {
        bail!("nft refused to delete the VM table {name}");
    }
    Ok(1)
}

/// The shared table's listing: None when it is not loaded, Err when nft cannot say.
fn shared_table() -> Result<Option<String>> {
    let tables = list_tables()?;
    if !isolation::table_in(&tables, isolation::TABLE_NAME) {
        return Ok(None);
    }
    let output = Command::new("nft")
        .args(["list", "table", "inet", isolation::TABLE_NAME])
        .output()
        .context("run nft (is nftables installed?)")?;
    if !output.status.success() {
        bail!("nft cannot list the shared table");
    }
    Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
}

fn script(allow: &[Cidr]) -> Result<String> {
    // A host without a readable resolv.conf gets no DNS opening.
    let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    // An older watcher's VM rule in the shared table is kept until the VM table of its own range is
    // loaded. Its range is read from the table, so no environment can drop it. An unreadable table
    // refuses the load: the table in place stays.
    let old = match shared_table()? {
        Some(text) => isolation::legacy_rule_range_in(&text),
        None => None,
    };
    let own_loaded = match old {
        Some(range) => list_tables()
            .map(|tables| isolation::table_in(&tables, &isolation::vm_table_name(range.0, range.1)))
            .map_err(|_| ()),
        None => Ok(false),
    };
    let legacy = isolation::legacy_vm_range(old, own_loaded).map_err(|()| {
        anyhow::anyhow!("nft cannot say whether the VM table of the older rule is loaded: the policy is not loaded")
    })?;
    Ok(isolation::ruleset_with_legacy_vm_chain(
        allow,
        &isolation::resolvers(&resolv_conf),
        legacy,
    ))
}

fn load(allow: &[Cidr]) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("run nft (is nftables installed?)")?;
    child
        .stdin
        .take()
        .context("open nft's input")?
        .write_all(script(allow)?.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "nft refused the policy ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

pub async fn run(command: NetworkPolicyCommand) -> Result<()> {
    let env = std::env::var(ALLOW_ENV).ok();
    match command {
        NetworkPolicyCommand::Print { allow } => {
            print!("{}", script(&allowed(allow, env)?)?);
        }
        NetworkPolicyCommand::Apply { allow, watch } => {
            let allow = allowed(allow, env)?;
            load(&allow)?;
            println!("Workload network policy loaded ({} opened)", allow.len());
            if let Some(seconds) = watch {
                loop {
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    if let Err(error) = load(&allow) {
                        tracing::error!(%error, "failed to load the workload network policy");
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_and_environment_are_both_read() {
        let flags = vec!["192.168.1.20/32".parse().expect("cidr")];
        let all = allowed(flags, Some(" 10.1.0.0/16, ,fd00::/8".to_string())).expect("allowed");
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn a_malformed_range_is_refused() {
        assert!(allowed(Vec::new(), Some("10.0.0.0/8; flush ruleset".to_string())).is_err());
    }

    // Real nft and real processes, one sequence (the environment and PATH are process-wide). Run as
    // root in a network namespace: `unshare -n cargo test -p agent-cli -- --ignored real_nft`.
    const VM_RANGE: (u32, u32) = (61200, 61263);
    const VM_UID: u32 = 61210; // in the range; no other process of the host runs as it

    fn nft_load(script: &str) -> bool {
        use std::io::Write as _;
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("nft");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(script.as_bytes())
            .expect("write");
        child.wait().expect("wait").success()
    }

    fn nft_listing() -> String {
        String::from_utf8_lossy(
            &Command::new("nft")
                .args(["list", "tables"])
                .output()
                .expect("nft")
                .stdout,
        )
        .into_owned()
    }

    fn nft_delete(family: &str, table: &str) {
        let _ = Command::new("nft")
            .args(["delete", "table", family, table])
            .status();
    }

    // A process named like the VMM, under the VM's uid: /proc sees it, pgrep -x does not (VH80).
    fn vh80_dump(label: &str, vmm: &mut std::process::Child, dir: &std::path::Path) {
        let pid = vmm.id();
        eprintln!(
            "VH80DIAG {label}: pid={pid} expected_uid={VM_UID} program={} dir_exists={}",
            dir.join("cloud-hypervisor").display(),
            dir.exists()
        );
        eprintln!("VH80DIAG {label}: try_wait={:?}", vmm.try_wait());
        match std::fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => {
                let keep = |l: &&str| {
                    l.starts_with("Name:")
                        || l.starts_with("State:")
                        || l.starts_with("Uid:")
                        || l.starts_with("Threads:")
                        || l.starts_with("PPid:")
                };
                for line in status.lines().filter(keep) {
                    eprintln!("VH80DIAG {label}: {line}");
                }
            }
            Err(error) => eprintln!("VH80DIAG {label}: /proc/{pid}/status unreadable: {error}"),
        }
        let mut seen = 0;
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(status) = std::fs::read_to_string(entry.path().join("status")) {
                    let uid_line = status.lines().find(|l| l.starts_with("Uid:")).unwrap_or("");
                    if uid_line.contains("61210") && seen < 20 {
                        seen += 1;
                        let state = status
                            .lines()
                            .find(|l| l.starts_with("State:"))
                            .unwrap_or("");
                        let nm = status
                            .lines()
                            .find(|l| l.starts_with("Name:"))
                            .unwrap_or("");
                        eprintln!("VH80DIAG {label}: uid61210 proc {name}: {nm} | {state}");
                    }
                }
            }
        }
        eprintln!("VH80DIAG {label}: processes under 61210 listed: {seen}");
        for f in ["child.err", "child.out"] {
            let text =
                std::fs::read_to_string(dir.join(f)).unwrap_or_else(|e| format!("unreadable: {e}"));
            eprintln!("VH80DIAG {label}: {f} = {text:?}");
        }
        eprintln!(
            "VH80DIAG {label}: dir listing: {:?}",
            std::fs::read_dir(dir)
                .map(|rd| rd.flatten().map(|e| e.file_name()).collect::<Vec<_>>())
        );
    }

    fn spawn_vmm(dir: &std::path::Path) -> std::process::Child {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        std::fs::create_dir_all(dir).expect("dir");
        let vmm = dir.join("cloud-hypervisor");
        std::fs::copy("/bin/sleep", &vmm).expect("copy");
        std::fs::set_permissions(&vmm, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let err = std::fs::File::create(dir.join("child.err")).expect("err file");
        let out = std::fs::File::create(dir.join("child.out")).expect("out file");
        eprintln!(
            "VH80DIAG sleep binary: {:?}",
            std::fs::metadata("/bin/sleep")
                .map(|m| (m.len(), std::os::unix::fs::MetadataExt::mode(&m)))
        );
        eprintln!(
            "VH80DIAG copy: {:?}",
            std::fs::metadata(&vmm).map(|m| (
                m.len(),
                std::os::unix::fs::MetadataExt::mode(&m),
                std::os::unix::fs::MetadataExt::uid(&m)
            ))
        );
        Command::new(&vmm)
            .arg("300")
            .uid(VM_UID)
            .stderr(err)
            .stdout(out)
            .spawn()
            .expect("spawn the VMM")
    }

    #[test]
    #[ignore = "needs root and nft: run as `unshare -n cargo test -p agent-cli -- --ignored real_nft`"]
    fn real_nft_vm_tables_processes_and_the_old_rule() {
        let (first, last) = VM_RANGE;
        let own = isolation::vm_table_name(first, last);
        let other = isolation::vm_table_name(61264, 61327);
        let dir = std::env::temp_dir().join(format!("vh80-{}", std::process::id()));
        for name in [isolation::TABLE_NAME, own.as_str(), other.as_str()] {
            nft_delete("inet", name);
        }
        nft_delete("ip", "openinfra_vm_3");
        nft_delete("ip", "openinfra_vm_3_nat");

        // VH80: a real VMM-named process under the VM's uid is seen; a range without it is not.
        let mut vmm = spawn_vmm(&dir);
        std::thread::sleep(Duration::from_millis(200));
        vh80_dump("after 200 ms", &mut vmm, &dir);
        std::thread::sleep(Duration::from_secs(1));
        vh80_dump("after 1.2 s", &mut vmm, &dir);
        assert_eq!(
            vmm_running(VM_RANGE),
            Some(true),
            "VH80: the VMM under the range is seen"
        );
        assert_eq!(
            vmm_running((61300, 61363)),
            Some(false),
            "no VMM under another range"
        );

        // VH83 and VH80: with the configured range's VMM running, its table stays.
        assert!(
            nft_load(&isolation::vm_table_script(first, last)),
            "own table loads"
        );
        assert!(
            nft_load(&isolation::vm_table_script(61264, 61327)),
            "other table loads"
        );
        assert!(
            nft_load("table ip openinfra_vm_3\ntable ip openinfra_vm_3_nat\n"),
            "guards load"
        );
        std::env::set_var("OPENINFRA_AGENT_VM_ID_RANGE", format!("{first}-{last}"));
        assert_eq!(
            remove_vm_tables_if_none_runs().expect("remove"),
            0,
            "VH80: a running VMM keeps its table"
        );
        assert!(
            nft_listing().contains(&own),
            "VH80: the table is still there"
        );
        // VH83 and VH81: once the VMM ends, only the configured range's table goes.
        let _ = vmm.kill();
        let _ = vmm.wait();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            remove_vm_tables_if_none_runs().expect("remove"),
            1,
            "VMM gone: its table goes"
        );
        let listing = nft_listing();
        assert!(!listing.contains(&own), "VH83: the own table is removed");
        assert!(
            listing.contains(&other),
            "VH83: another range's table is kept"
        );
        assert!(
            listing.contains("openinfra_vm_3") && listing.contains("openinfra_vm_3_nat"),
            "VH81: the guards are kept"
        );

        // VH83: no configured range, nothing is removed.
        std::env::remove_var("OPENINFRA_AGENT_VM_ID_RANGE");
        assert_eq!(
            remove_vm_tables_if_none_runs().expect("remove"),
            0,
            "VH83: no own range, nothing removed"
        );
        assert!(nft_listing().contains(&other));

        // VH82: an old rule in the shared table is kept until its own range's table is loaded.
        nft_delete("inet", &other);
        assert!(
            nft_load(&isolation::ruleset_with_legacy_vm_chain(
                &[],
                &[],
                Some(VM_RANGE)
            )),
            "old rule loads"
        );
        let kept = script(&[]).expect("script");
        assert!(
            kept.contains(&format!("meta skuid {first}-{last}")),
            "VH82: no env needed, the old rule is kept"
        );
        assert!(
            nft_load(&isolation::vm_table_script(61264, 61327)),
            "another range's table"
        );
        assert!(
            script(&[])
                .expect("script")
                .contains(&format!("meta skuid {first}-{last}")),
            "VH82: another range's table does not drop it"
        );
        assert!(
            nft_load(&isolation::vm_table_script(first, last)),
            "its own table"
        );
        assert!(
            !script(&[])
                .expect("script")
                .contains(&format!("meta skuid {first}-{last}")),
            "VH82: its own table replaces the old rule"
        );

        // VH82: an unreadable nft refuses the load instead of dropping the old rule.
        assert!(nft_load(&isolation::ruleset_with_legacy_vm_chain(
            &[],
            &[],
            Some(VM_RANGE)
        )));
        nft_delete("inet", &own);
        let shim = dir.join("shim");
        std::fs::create_dir_all(&shim).expect("shim");
        std::fs::write(shim.join("nft"), "#!/bin/sh\nexit 1\n").expect("shim");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(shim.join("nft"), std::fs::Permissions::from_mode(0o755))
            .expect("mode");
        let path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{path}", shim.display()));
        assert!(
            script(&[]).is_err(),
            "VH82: an unreadable table refuses the load"
        );
        std::env::set_var("PATH", path);

        for name in [isolation::TABLE_NAME, other.as_str()] {
            nft_delete("inet", name);
        }
        nft_delete("ip", "openinfra_vm_3");
        nft_delete("ip", "openinfra_vm_3_nat");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exited_vmm_with_a_uid_in_the_range_is_not_running() {
        let range = (61200, 61263);
        let live =
            "Name:\tcloud-hyperviso\nState:\tS (sleeping)\nUid:\t61210\t61210\t61210\t61210\n";
        let zombie =
            "Name:\tcloud-hyperviso\nState:\tZ (zombie)\nUid:\t61210\t61210\t61210\t61210\nThreads:\t1\n";
        let dead = "Name:\tcloud-hyperviso\nState:\tX (dead)\nUid:\t61210\t61210\t61210\t61210\nThreads:\t0\n";
        // the first thread has ended and three others still run: a live process
        let first_thread_ended = "Name:\tcloud-hyperviso\nState:\tZ (zombie)\nUid:\t61210\t61210\t61210\t61210\nThreads:\t4\n";
        let no_count =
            "Name:\tcloud-hyperviso\nState:\tZ (zombie)\nUid:\t61210\t61210\t61210\t61210\n";
        let other = "Name:\tbash\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\n";
        assert!(
            counts_as_running(live, range),
            "a live VMM under the range counts"
        );
        assert!(!counts_as_running(zombie, range), "a zombie keeps no table");
        assert!(
            counts_as_running(first_thread_ended, range),
            "a VMM whose first thread has ended still counts"
        );
        assert!(
            counts_as_running(no_count, range),
            "without a thread count nothing says it has exited"
        );
        assert!(
            !counts_as_running(dead, range),
            "a dead process keeps no table"
        );
        assert!(
            !counts_as_running(other, range),
            "a process under another uid does not count"
        );
    }
}
