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

/// Whether a cloud-hypervisor process runs: Some(true/false), or None when pgrep cannot say.
fn vmm_running() -> Option<bool> {
    let status = Command::new("pgrep")
        .args(["-x", "cloud-hypervisor"])
        .status()
        .ok()?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

/// Removes this host's VM tables when VMs are off and no VMM runs: the rules of VMs that are gone
/// go with them. When it cannot be told whether a VMM runs, the tables stay.
pub fn remove_vm_tables_if_none_runs() -> Result<usize> {
    if vmm_running() != Some(false) {
        return Ok(0);
    }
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
    let names = isolation::vm_table_names_in(&String::from_utf8_lossy(&output.stdout));
    for name in &names {
        let status = Command::new("nft")
            .args(["delete", "table", "inet", name])
            .status()
            .with_context(|| format!("delete the VM table {name}"))?;
        if !status.success() {
            bail!("nft refused to delete the VM table {name}");
        }
    }
    Ok(names.len())
}

/// Whether any Agent's VM table is loaded: Ok(true/false), or Err when nft cannot say.
fn vm_tables_loaded() -> Result<bool, ()> {
    let output = Command::new("nft")
        .args(["list", "tables"])
        .output()
        .map_err(|_| ())?;
    if !output.status.success() {
        return Err(());
    }
    Ok(!isolation::vm_table_names_in(&String::from_utf8_lossy(&output.stdout)).is_empty())
}

fn script(allow: &[Cidr]) -> Result<String> {
    // A host without a readable resolv.conf gets no DNS opening.
    let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    // The VMs' uid range, read as the Agent reads it. Compose passes the variable empty when no VM
    // backend is set up: that is no range.
    let range = match std::env::var("OPENINFRA_AGENT_VM_ID_RANGE") {
        Ok(text) if !text.trim().is_empty() => {
            let range = agent_executor::vm::ids::IdRange::parse(&text)
                .with_context(|| format!("OPENINFRA_AGENT_VM_ID_RANGE: {text}"))?;
            Some((range.start, range.end))
        }
        _ => None,
    };
    // The VM rules live in the Agent's own table, which this script never names. Only an upgraded
    // host keeps an older rule here, until that Agent's table is loaded.
    let legacy = isolation::legacy_vm_range(range, vm_tables_loaded());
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
