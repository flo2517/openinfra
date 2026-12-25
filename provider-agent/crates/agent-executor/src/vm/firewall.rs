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
use crate::isolation::TABLE_NAME;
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
/// Agent's own id range (VH23). The VM backend refuses to start without either: the table is loaded
/// by another process from its own environment, and without the rule the VMMs are not refused by uid.
/// What the isolation table is, as the host shows it (VH56): the three answers are told apart,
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
    let output = match runner.run(
        "nft",
        &[
            "list".to_string(),
            "table".to_string(),
            "inet".to_string(),
            TABLE_NAME.to_string(),
        ],
    ) {
        Ok(output) => output,
        Err(error) => return IsolationState::NoAnswer(format!("running nft: {error}")),
    };
    if !output.status.success() {
        return IsolationState::Missing(format!(
            "the isolation table {TABLE_NAME} is not loaded (run openinfra-agent network-policy apply first)"
        ));
    }
    let rule = format!("meta skuid {}-{}", vm_ids.start, vm_ids.end);
    if !String::from_utf8_lossy(&output.stdout).contains(&rule) {
        return IsolationState::Missing(format!(
            "the isolation table {TABLE_NAME} has no `{rule}` rule (run network-policy apply with OPENINFRA_AGENT_VM_ID_RANGE set to this Agent's range)"
        ));
    }
    IsolationState::Loaded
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

    // VH23: the Agent refuses to start unless the loaded table carries this Agent's uid rule.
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
            b"table inet openinfra_isolation { chain output { meta skuid 1500000000-1500000063 reject } }".to_vec(),
            true,
        );
        assert!(check_isolation_loaded(&with, ids).is_ok());
        let other = Listing(
            b"table inet openinfra_isolation { chain output { meta skuid 1600000000-1600000063 reject } }".to_vec(),
            true,
        );
        assert!(check_isolation_loaded(&other, ids).is_err());
        let missing = Listing(Vec::new(), false);
        assert!(check_isolation_loaded(&missing, ids).is_err());
    }
}
