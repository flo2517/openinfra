//! VM network policy (ADR-079 amendment 1). A VM's tap is named with the container
//! bridge prefix, so the container isolation table (`isolation::ruleset`) already refuses
//! it the host, the private and metadata ranges, and other workloads. This module adds
//! only what the container side does not have: anti-spoofing (a tap may send only from
//! its own guest address), no IPv6 from a tap, and masquerading of the guest's /30. Those
//! rules live in one table per VM slot, which this module alone creates and deletes, so
//! the operator's apply of the shared table never races them.

use std::net::Ipv4Addr;
use std::path::Path;

use super::ids::IdRange;
use crate::isolation::{vm_table_name, vm_table_script};
use crate::rate_limit::CommandRunner;
use crate::ExecutorError;

/// The per-VM table names of a slot: the filter table and its NAT table.
pub fn guard_tables(slot: u32) -> (String, String) {
    (
        format!("openinfra_vm_{slot}"),
        format!("openinfra_vm_{slot}_nat"),
    )
}

/// The nftables script for one VM's guard. Loading it replaces the slot's tables in one
/// transaction (the delete-then-create idiom of `isolation::ruleset`).
pub fn guard_script(slot: u32, tap: &str, guest: Ipv4Addr) -> String {
    let (filter, nat) = guard_tables(slot);
    format!(
        "table inet {filter}\n\
         delete table inet {filter}\n\
         table inet {filter} {{\n  chain guard {{\n    \
         type filter hook prerouting priority -20; policy accept;\n    \
         iifname \"{tap}\" ip saddr != {guest} counter drop\n    \
         iifname \"{tap}\" meta nfproto ipv6 drop\n  }}\n}}\n\
         table ip {nat}\n\
         delete table ip {nat}\n\
         table ip {nat} {{\n  chain guest_nat {{\n    \
         type nat hook postrouting priority srcnat; policy accept;\n    \
         ip saddr {guest} oifname != \"{tap}\" masquerade\n  }}\n}}\n"
    )
}

/// The script that removes a slot's guard tables.
pub fn guard_teardown(slot: u32) -> String {
    let (filter, nat) = guard_tables(slot);
    format!("delete table inet {filter}\ndelete table ip {nat}\n")
}

/// Whether the shared isolation table is loaded on this host, with the VMMs' uid rule for this
/// Agent's own id range. The VM backend refuses to start without either: the table is loaded
/// by another process from its own environment, and without the rule the VMMs are not refused by uid.
/// What the isolation table is, as the host shows it: the three answers are told apart,
/// since only one of them means the table really is not there.
#[derive(Debug)]
pub enum IsolationState {
    /// The table holds this Agent's VM rule.
    Loaded,
    /// nft answered and the table or its VM rule is not there (flushed, or never applied).
    Missing(String),
    /// nft did not run or gave no usable answer: nothing is known about the table.
    NoAnswer(String),
}

pub fn isolation_state(runner: &dyn CommandRunner, vm_ids: IdRange) -> IsolationState {
    let table = vm_table_name(vm_ids.start, vm_ids.end);
    let output = match runner.run(
        "nft",
        &[
            "list".to_string(),
            "table".to_string(),
            "inet".to_string(),
            table.clone(),
        ],
    ) {
        Ok(output) => output,
        Err(error) => return IsolationState::NoAnswer(format!("running nft: {error}")),
    };
    if !output.status.success() {
        // A failed listing is a missing table only when nft answers at all: a missing table and
        // a missing permission both exit non-zero, so the answer is asked for separately.
        return match runner.run("nft", &["list".to_string(), "tables".to_string()]) {
            Ok(tables) if tables.status.success() => {
                IsolationState::Missing(format!("the VM table {table} is not loaded"))
            }
            Ok(_) => IsolationState::NoAnswer(format!(
                "nft cannot list the tables: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => IsolationState::NoAnswer(format!("running nft: {error}")),
        };
    }
    let rule = format!("meta skuid {}-{}", vm_ids.start, vm_ids.end);
    if !String::from_utf8_lossy(&output.stdout).contains(&rule) {
        return IsolationState::Missing(format!("the VM table {table} has no `{rule}` rule"));
    }
    // The guest protections are the shared table's forward and input chains (the watcher loads it):
    // a VM is refused while they are not there.
    let shared = match runner.run(
        "nft",
        &[
            "list".to_string(),
            "table".to_string(),
            "inet".to_string(),
            crate::isolation::TABLE_NAME.to_string(),
        ],
    ) {
        Ok(output) => output,
        Err(error) => return IsolationState::NoAnswer(format!("running nft: {error}")),
    };
    if !shared.status.success() {
        return IsolationState::Missing(format!(
            "the isolation table {} is not loaded (the network-policy watcher loads it)",
            crate::isolation::TABLE_NAME
        ));
    }
    let listing = String::from_utf8_lossy(&shared.stdout);
    if !listing.contains("chain forward") || !listing.contains("chain input") {
        return IsolationState::Missing(format!(
            "the isolation table {} has no forward or input chain",
            crate::isolation::TABLE_NAME
        ));
    }
    IsolationState::Loaded
}

/// Loads this Agent's VM table for its range, replacing the one there is, in one nft run. Only the
/// Agent that owns the range calls it.
pub fn load_vm_table(
    runner: &dyn CommandRunner,
    folder: &Path,
    vm_ids: IdRange,
) -> Result<(), ExecutorError> {
    // A fresh host has no VM folder yet: it is made here, before the table file is written.
    std::fs::create_dir_all(folder)
        .map_err(|error| ExecutorError::Engine(format!("creating the VM folder: {error}")))?;
    let path = folder.join("vm-table.nft");
    load_guard(runner, &path, &vm_table_script(vm_ids.start, vm_ids.end))
}

#[cfg(test)]
mod isolation_state_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Output;
    use std::sync::Mutex;

    /// Canned answers for the two nft calls, in the order they are made.
    struct Canned {
        answers: Mutex<Vec<std::io::Result<Output>>>,
    }

    impl CommandRunner for Canned {
        fn run(&self, _program: &str, _args: &[String]) -> std::io::Result<Output> {
            let mut answers = self.answers.lock().expect("answers");
            if answers.is_empty() {
                return Err(std::io::Error::other("no canned answer left"));
            }
            answers.remove(0)
        }
    }

    fn out(code: i32, stdout: &str) -> std::io::Result<Output> {
        Ok(Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    fn ids() -> IdRange {
        IdRange {
            start: 61000,
            end: 61007,
        }
    }

    fn table_with_rule() -> String {
        format!(
            "table inet {} {{\n  meta skuid 61000-61007 reject\n}}\n",
            vm_table_name(61000, 61007)
        )
    }

    #[test]
    fn a_loaded_table_with_the_vm_rule_is_loaded() {
        let runner = Canned {
            answers: Mutex::new(vec![
                out(0, &table_with_rule()),
                out(0, "table inet openinfra_isolation {\n  chain forward {\n  }\n  chain input {\n  }\n}\n"),
            ]),
        };
        assert!(matches!(
            isolation_state(&runner, ids()),
            IsolationState::Loaded
        ));
    }

    #[test]
    fn a_missing_table_that_nft_lists_without_it_is_missing() {
        let runner = Canned {
            answers: Mutex::new(vec![out(1, ""), out(0, "table ip nat {\n}\n")]),
        };
        assert!(matches!(
            isolation_state(&runner, ids()),
            IsolationState::Missing(_)
        ));
    }

    #[test]
    fn a_failed_nft_with_no_answer_is_no_answer_not_missing() {
        // No table and no permission both exit 1; a listing of the tables that fails too is no answer.
        let runner = Canned {
            answers: Mutex::new(vec![out(1, ""), out(1, "")]),
        };
        assert!(matches!(
            isolation_state(&runner, ids()),
            IsolationState::NoAnswer(_)
        ));
    }

    #[test]
    fn an_nft_that_cannot_be_run_is_no_answer() {
        let runner = Canned {
            answers: Mutex::new(vec![Err(std::io::Error::other("no nft"))]),
        };
        assert!(matches!(
            isolation_state(&runner, ids()),
            IsolationState::NoAnswer(_)
        ));
    }

    #[test]
    fn a_table_without_this_agents_rule_is_missing() {
        let runner = Canned {
            answers: Mutex::new(vec![out(
                0,
                &format!("table inet {} {{\n}}\n", vm_table_name(61000, 61007)),
            )]),
        };
        assert!(matches!(
            isolation_state(&runner, ids()),
            IsolationState::Missing(_)
        ));
    }
}

pub fn check_isolation_loaded(
    runner: &dyn CommandRunner,
    vm_ids: IdRange,
) -> Result<(), ExecutorError> {
    match isolation_state(runner, vm_ids) {
        IsolationState::Loaded => Ok(()),
        IsolationState::Missing(reason) | IsolationState::NoAnswer(reason) => Err(
            ExecutorError::Engine(format!("the VM backend is refused: {reason}")),
        ),
    }
}

/// What a VM start needs before it runs: this Agent's VM table is loaded (a fresh host has none),
/// then the isolation is checked. The check alone would refuse every start on a fresh host.
pub fn prepare_start(
    runner: &dyn CommandRunner,
    folder: &Path,
    vm_ids: IdRange,
) -> Result<(), ExecutorError> {
    load_vm_table(runner, folder, vm_ids)?;
    check_isolation_loaded(runner, vm_ids)
}

/// Loads a guard script from `path` (written by the caller in the VM's own folder). A
/// failure refuses the VM before it starts.
pub fn load_guard(
    runner: &dyn CommandRunner,
    path: &Path,
    script: &str,
) -> Result<(), ExecutorError> {
    use std::io::Write as _;
    let _ = std::fs::remove_file(path);
    let mut file = super::disk::create_new_no_follow(path)
        .map_err(|error| ExecutorError::Engine(format!("writing the VM guard: {error}")))?;
    file.write_all(script.as_bytes())
        .map_err(|error| ExecutorError::Engine(format!("writing the VM guard: {error}")))?;
    let output = runner
        .run(
            "nft",
            &["-f".to_string(), path.to_string_lossy().to_string()],
        )
        .map_err(|error| ExecutorError::Engine(format!("running nft: {error}")))?;
    if !output.status.success() {
        return Err(ExecutorError::Engine(format!(
            "the VM guard did not load, so the VM is not started: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Whether the kernel's IPv4 forwarding value (`/proc/sys/net/ipv4/ip_forward`) is on.
/// Without it a guest's traffic never leaves the host.
pub fn ip_forwarding_enabled(proc_value: &str) -> bool {
    proc_value.trim() == "1"
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUEST: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);

    #[test]
    fn the_guard_pins_the_source_of_its_tap_to_its_own_guest() {
        let script = guard_script(3, "oinfra1a2b3c4d", GUEST);
        assert!(script.contains("iifname \"oinfra1a2b3c4d\" ip saddr != 10.200.0.2 counter drop"));
        assert!(script.contains("iifname \"oinfra1a2b3c4d\" meta nfproto ipv6 drop"));
        assert!(script.contains("ip saddr 10.200.0.2 oifname != \"oinfra1a2b3c4d\" masquerade"));
    }

    #[test]
    fn the_guard_replaces_only_its_own_slot_tables() {
        use crate::isolation::TABLE_NAME;
        let script = guard_script(3, "oinfra1a2b3c4d", GUEST);
        assert!(script.contains("table inet openinfra_vm_3\ndelete table inet openinfra_vm_3"));
        assert!(script.contains("table ip openinfra_vm_3_nat\ndelete table ip openinfra_vm_3_nat"));
        assert!(
            !script.contains(TABLE_NAME),
            "the shared table is never touched"
        );
        assert_eq!(
            guard_teardown(3),
            "delete table inet openinfra_vm_3\ndelete table ip openinfra_vm_3_nat\n"
        );
    }

    #[test]
    fn ip_forwarding_must_be_on() {
        assert!(ip_forwarding_enabled("1\n"));
        assert!(!ip_forwarding_enabled("0\n"));
        assert!(!ip_forwarding_enabled(""));
    }

    #[test]
    fn a_tap_name_takes_the_container_prefix_and_fits_ifnamsiz() {
        let name = crate::vm::tap::tap_device_name("openinfra-x");
        assert!(name.starts_with(crate::isolation::BRIDGE_PREFIX));
        assert!(name.len() < 16);
    }

    // the Agent refuses to start unless the loaded table carries this Agent's uid rule.
    struct Listing(Vec<u8>, bool);

    impl CommandRunner for Listing {
        fn run(&self, _program: &str, _args: &[String]) -> std::io::Result<std::process::Output> {
            use std::os::unix::process::ExitStatusExt;
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(if self.1 { 0 } else { 1 << 8 }),
                stdout: self.0.clone(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn the_agent_refuses_to_start_without_its_own_uid_rule() {
        let ids = IdRange::parse("1500000000-1500000063").expect("range");
        let with = Listing(
            b"table inet openinfra_vm_1500000000_1500000063 { chain output { meta skuid 1500000000-1500000063 reject } }".to_vec(),
            true,
        );
        // the Listing answers every call alike: its text also has the shared table's chains
        let with_shared = Listing(
            b"table inet openinfra_vm_1500000000_1500000063 { chain output { meta skuid 1500000000-1500000063 reject } }\nchain forward { }\nchain input { }".to_vec(),
            true,
        );
        assert!(check_isolation_loaded(&with_shared, ids).is_ok());
        assert!(
            check_isolation_loaded(&with, ids).is_err(),
            "no shared table chains: refused (VH78)"
        );
        let other = Listing(
            b"table inet openinfra_vm_1600000000_1600000063 { chain output { meta skuid 1600000000-1600000063 reject } }".to_vec(),
            true,
        );
        assert!(check_isolation_loaded(&other, ids).is_err());
        let missing = Listing(Vec::new(), false);
        assert!(check_isolation_loaded(&missing, ids).is_err());
    }

    // Real nft in this process's network namespace: run as root in `unshare -n`, with --ignored.
    fn real_load(script: &str) -> bool {
        use std::io::Write as _;
        let mut child = std::process::Command::new("nft")
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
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

    fn real_delete(table: &str) {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", table])
            .status();
    }

    // VH78 and VH79, with real nft: the shared table's chains are part of the VM's check, and a
    // fresh host starts a VM once its own table is loaded by the start path.
    #[test]
    #[ignore = "needs root and nft: run as `unshare -n cargo test -- --ignored real_nft`"]
    fn real_nft_vm_start_needs_the_shared_chains_and_loads_its_own_table() {
        let ids = IdRange::parse("61200-61263").expect("range");
        let runner = crate::rate_limit::SystemCommandRunner;
        // A folder that does not exist yet, as on a fresh host: the start path makes it.
        let folder = std::env::temp_dir()
            .join(format!("vh79-{}", std::process::id()))
            .join("vm-sockets");
        let _ = std::fs::remove_dir_all(folder.parent().expect("parent"));
        real_delete(crate::isolation::TABLE_NAME);
        real_delete(&vm_table_name(ids.start, ids.end));
        // VH79: a fresh host has no own table; the check alone refuses, the start path loads it first.
        assert!(
            real_load(&crate::isolation::ruleset(&[], &[])),
            "shared table loads"
        );
        assert!(
            check_isolation_loaded(&runner, ids).is_err(),
            "no own table: the check alone refuses"
        );
        assert!(
            prepare_start(&runner, &folder, ids).is_ok(),
            "VH79: the start path loads the own table, then checks"
        );
        // VH78: a flushed shared table refuses a VM even with the own table there.
        real_delete(crate::isolation::TABLE_NAME);
        assert!(
            check_isolation_loaded(&runner, ids).is_err(),
            "VH78: the shared table's chains are checked for a VM"
        );
        assert!(real_load(&crate::isolation::ruleset(&[], &[])));
        assert!(check_isolation_loaded(&runner, ids).is_ok());
        real_delete(crate::isolation::TABLE_NAME);
        real_delete(&vm_table_name(ids.start, ids.end));
        let _ = std::fs::remove_dir_all(folder.parent().expect("parent"));
    }
}
