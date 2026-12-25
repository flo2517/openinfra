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

/// Saves the applied list for the Agent. A failure is a warning that says what is lost: the Agent
/// then cannot load the table again after a flush.
fn save_list_warning(path: &std::path::Path, allow: &[Cidr]) {
    if let Err(error) = agent_executor::isolation::save_allow(path, allow) {
        tracing::warn!(
            %error,
            path = %path.display(),
            "the applied list is not saved: the Agent cannot load the table again after a flush until network-policy apply can write it"
        );
    }
}

/// The VM uid range of the table already loaded: the `meta skuid START-END` of its output chain.
fn loaded_vm_range_in(listing: &str) -> Option<(u32, u32)> {
    let rest = listing.split("meta skuid ").nth(1)?;
    let token = rest.split_whitespace().next()?;
    let (start, end) = token.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

/// The VM range of the table loaded now, if it has one (see `loaded_vm_range_in`). A table that
/// cannot be listed has no range to keep.
fn loaded_vm_range() -> Option<(u32, u32)> {
    let output = Command::new("nft")
        .args(["list", "table", "inet", isolation::TABLE_NAME])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let range = loaded_vm_range_in(&String::from_utf8_lossy(&output.stdout))?;
    tracing::warn!(
        start = range.0,
        end = range.1,
        "OPENINFRA_AGENT_VM_ID_RANGE is empty: keeping the VM range of the loaded table"
    );
    Some(range)
}

fn script(allow: &[Cidr]) -> Result<String> {
    // A host without a readable resolv.conf gets no DNS opening.
    let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    // the VMs' uid range, the same setting the Agent reads, so its VMMs are refused by uid.
    let vm_uids = match std::env::var("OPENINFRA_AGENT_VM_ID_RANGE") {
        Ok(text) if !text.trim().is_empty() => {
            let range = agent_executor::vm::ids::IdRange::parse(&text)
                .with_context(|| format!("OPENINFRA_AGENT_VM_ID_RANGE: {text}"))?;
            Some((range.start, range.end))
        }
        // Compose passes the variable empty when no VM backend is set up: that is no range, but a
        // VM rule already loaded is kept, so a watcher started without the range never drops it.
        _ => loaded_vm_range(),
    };
    Ok(isolation::ruleset_for_vms(
        allow,
        &isolation::resolvers(&resolv_conf),
        vm_uids,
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
            // The list is saved, so the Agent can load the table again after a flush.
            // Only a host with VMs needs the list; a failed save is a warning, never a failed apply,
            // since the reload of the containers' protection must go on on a read-only disk.
            if std::env::var("OPENINFRA_AGENT_VM_ID_RANGE")
                .is_ok_and(|text| !text.trim().is_empty())
            {
                save_list_warning(&agent_executor::isolation::allow_file(), &allow);
            }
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
    fn a_list_that_cannot_be_saved_is_a_warning_not_a_failure() {
        // A folder under a plain file can never be created: the save fails, and nothing panics.
        let dir = tempfile::tempdir().expect("dir");
        let blocker = dir.path().join("file");
        std::fs::write(&blocker, "x").expect("write");
        save_list_warning(&blocker.join("isolation-allow.json"), &[]);
    }

    #[test]
    fn a_malformed_range_is_refused() {
        assert!(allowed(Vec::new(), Some("10.0.0.0/8; flush ruleset".to_string())).is_err());
    }
}

#[cfg(test)]
mod loaded_vm_range_tests {
    use super::loaded_vm_range_in;

    #[test]
    fn the_vm_rule_of_a_listed_table_is_read() {
        let listing = "table inet openinfra_isolation {\n\tchain output {\n\t\ttype filter hook output priority filter - 10; policy accept;\n\t\tmeta skuid 61000-61063 reject with icmpx admin-prohibited\n\t}\n}\n";
        assert_eq!(loaded_vm_range_in(listing), Some((61000, 61063)));
    }

    #[test]
    fn a_table_without_a_vm_rule_has_no_range_to_keep() {
        let listing = "table inet openinfra_isolation {\n\tchain output {\n\t\tmeta l4proto tcp accept\n\t}\n}\n";
        assert_eq!(loaded_vm_range_in(listing), None);
        assert_eq!(loaded_vm_range_in(""), None);
    }

    #[test]
    fn a_rule_with_a_garbled_range_is_not_kept() {
        assert_eq!(loaded_vm_range_in("meta skuid 61000- reject"), None);
        assert_eq!(loaded_vm_range_in("meta skuid x-y reject"), None);
    }
}
