//! ADR-035 §3 and its amendment of 2026-12-30: nftables enforcement of a
//! workload's Neutron security-group rules, on the host side of its veth pair.
//!
//! **Fail-closed.** Every frame to or from the workload that no rule accepts is
//! dropped, so an empty rule set denies everything. There is no
//! allow-by-default case.
//!
//! **Where.** One `bridge`-family table with two chains per interface:
//! `from_<iface>` on `prerouting` (what the workload sends, before the bridge
//! learns or forwards it) and `to_<iface>` on `postrouting` (what it is about to
//! receive). Unlike a `netdev` chain, these see the connection a packet belongs
//! to, so a reply passes without a rule of its own. A bridge hook sees every
//! bridge port of the host: each chain accepts the other interfaces' frames
//! first, and ends with an unconditional drop rather than a drop policy.
//!
//! **Which rule where.** An egress rule is in `from_`, where the remote peer is
//! `ip daddr`; an ingress rule is in `to_`, where it is `ip saddr`. The
//! destination port is the one a rule names in both.
//!
//! **Addresses.** The workload may send only from the MAC and IPv4 address
//! Docker gave it, ARP included. Otherwise it could answer for another address,
//! or join a connection that was accepted for one.
//!
//! **Upgrade.** An earlier Agent used the `netdev` table of the same name, which
//! drops ARP and replies. It is deleted only once the new rules are in the
//! kernel: until then, and if they cannot be installed, it keeps the workload
//! closed.
//!
//! **Connections of an earlier workload.** A connection record outlives its
//! workload, and Docker gives the address to the next one, so the replies of the
//! first would reach the second. The first installation on an interface is
//! therefore closed, without replies or rules; then every record that names the
//! address is deleted, and only then are the rules put. If a step fails, the
//! interface stays closed and the next application starts again.
//!
//! **Teardown.** A bridge chain does not go with its interface. It matches by
//! name, so it does nothing afterwards; each application of rules removes the
//! chains of interfaces that are gone.

use crate::bandwidth::resolve_veth_name;
use crate::ExecutorError;
use agent_core::local_state::{SecurityGroupDirection, SecurityGroupProtocol, SecurityGroupRule};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use crate::rate_limit::CommandRunner;

/// The table's name, in the `bridge` family and, before the upgrade, `netdev`.
const TABLE_NAME: &str = "openinfra_sg";

/// Prefixes of the chains of an earlier Agent, in the `netdev` table.
const OLD_CHAINS: [&str; 2] = ["sg_in_", "sg_out_"];

/// The addresses Docker gave a workload on its one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadAddress {
    mac: String,
    ip: Ipv4Addr,
}

impl WorkloadAddress {
    /// Refuses anything but a MAC and an IPv4 address: both go into an nft script.
    pub fn parse(mac: &str, ip: &str) -> Result<Self, ExecutorError> {
        let octets: Vec<&str> = mac.split(':').collect();
        let is_mac = octets.len() == 6
            && octets
                .iter()
                .all(|octet| octet.len() == 2 && octet.bytes().all(|b| b.is_ascii_hexdigit()));
        match (is_mac, ip.parse()) {
            (true, Ok(ip)) => Ok(Self {
                mac: mac.to_string(),
                ip,
            }),
            _ => Err(ExecutorError::Engine(format!(
                "not a MAC and an IPv4 address: {mac:?}, {ip:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// What the workload sends: its egress.
    From,
    /// What the workload receives: its ingress.
    To,
}

impl Side {
    const BOTH: [Side; 2] = [Side::From, Side::To];

    fn prefix(self) -> &'static str {
        match self {
            Side::From => "from_",
            Side::To => "to_",
        }
    }

    fn direction(self) -> SecurityGroupDirection {
        match self {
            Side::From => SecurityGroupDirection::Egress,
            Side::To => SecurityGroupDirection::Ingress,
        }
    }

    /// The hook, after connection tracking (-200) and, on `prerouting`, before
    /// br_netfilter (0) can rewrite an address.
    fn hook(self) -> &'static str {
        match self {
            Side::From => "prerouting priority -100",
            Side::To => "postrouting priority 0",
        }
    }
}

/// Removes every connection record that names `ip`: as its source, its destination, or the
/// source of a reply. `conntrack` says "0 flow entries have been deleted" and exits 1 when there
/// is none, which is not an error.
fn forget_connections(runner: &dyn CommandRunner, ip: &str) -> Result<(), ExecutorError> {
    for flag in ["-s", "-d", "-r"] {
        let args = ["-D".to_string(), flag.to_string(), ip.to_string()];
        let output = runner.run("conntrack", &args).map_err(|error| {
            ExecutorError::Engine(format!("run conntrack: {error} (install conntrack-tools)"))
        })?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !output.status.success() && !text.contains(": 0 flow entries have been deleted") {
            return Err(ExecutorError::Engine(format!(
                "conntrack could not forget the connections of {ip}: {}",
                text.trim()
            )));
        }
    }
    Ok(())
}

const REPLIES: &str = "ether type ip ct state established,related accept";

/// Everything `iface` needs, as one nft transaction: all of it is installed or
/// none, and a second application replaces the first. Without `rules` the
/// interface is closed: ARP only, no replies either.
fn install_script(
    iface: &str,
    address: &WorkloadAddress,
    rules: Option<&[SecurityGroupRule]>,
) -> String {
    let WorkloadAddress { mac, ip } = address;
    let mut script = format!("add table bridge {TABLE_NAME}\n");
    for side in Side::BOTH {
        let chain = format!("{TABLE_NAME} {}{iface}", side.prefix());
        script += &format!(
            "add chain bridge {chain} {{ type filter hook {} ; policy accept ; }}\nflush chain bridge {chain}\n",
            side.hook()
        );
        let mut lines = match side {
            Side::From => vec![
                format!("iifname != \"{iface}\" accept"),
                format!("ether saddr != {mac} drop"),
                format!("arp saddr ether {mac} arp saddr ip {ip} accept"),
                format!("ip saddr != {ip} drop"),
            ],
            Side::To => vec![
                format!("oifname != \"{iface}\" accept"),
                "ether type arp accept".to_string(),
            ],
        };
        if let Some(rules) = rules {
            lines.push(REPLIES.to_string());
            lines.extend(
                rules
                    .iter()
                    .filter(|rule| rule.direction == side.direction())
                    .map(rule_text),
            );
        }
        lines.push("drop".to_string());
        for line in lines {
            script += &format!("add rule bridge {chain} {line}\n");
        }
    }
    script
}

fn rule_text(rule: &SecurityGroupRule) -> String {
    let ports = || {
        format!(
            "{}-{}",
            rule.port_range_min.unwrap_or(0),
            rule.port_range_max.unwrap_or(0)
        )
    };
    let protocol = match rule.protocol {
        SecurityGroupProtocol::Tcp => format!("tcp dport {} ", ports()),
        SecurityGroupProtocol::Udp => format!("udp dport {} ", ports()),
        SecurityGroupProtocol::Icmp => "ip protocol icmp ".to_string(),
        SecurityGroupProtocol::Any => String::new(),
    };
    let remote = match rule.direction {
        SecurityGroupDirection::Egress => "daddr",
        SecurityGroupDirection::Ingress => "saddr",
    };
    format!("{protocol}ip {remote} {} accept", rule.remote_ip_prefix)
}

/// A transaction the kernel checks and does not apply.
fn probe_script() -> String {
    let table = format!("{TABLE_NAME}_probe");
    format!(
        "add table bridge {table}\n\
         add chain bridge {table} probe {{ type filter hook prerouting priority -100 ; policy accept ; }}\n\
         add rule bridge {table} probe {REPLIES}\n"
    )
}

fn delete_script(family: &str, chains: &[String]) -> String {
    chains
        .iter()
        .map(|chain| {
            format!(
                "flush chain {family} {TABLE_NAME} {chain}\ndelete chain {family} {TABLE_NAME} {chain}\n"
            )
        })
        .collect()
}

/// Applies (or reports a failure applying) ADR-035 §3's fail-closed
/// security-group enforcement to a workload's veth pair.
pub struct SecurityGroupEnforcer {
    runner: Arc<dyn CommandRunner>,
}

impl SecurityGroupEnforcer {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    /// Refuses a host whose kernel cannot follow connections on a bridge, or
    /// that has no `conntrack` command. Changes nothing.
    pub fn check_host(&self) -> Result<(), ExecutorError> {
        self.runner
            .run("conntrack", &["--version".to_string()])
            .map_err(|error| {
                ExecutorError::Engine(format!(
                    "security groups are refused on this host: the conntrack command, which they \
                     need, did not run (package conntrack or conntrack-tools): {error}"
                ))
            })?;
        self.nft(&["--check", &probe_script()])
            .map(|_| ())
            .map_err(|error| {
                ExecutorError::Engine(format!(
                    "security groups are refused on this host: nft did not accept connection \
                     tracking on a bridge, which they need. The kernel must have \
                     nf_conntrack_bridge (CONFIG_NF_CONNTRACK_BRIDGE) and the Agent CAP_NET_ADMIN \
                     on the host network. {error}"
                ))
            })
    }

    /// Resolves `container_pid`'s host-side veth (via
    /// `bandwidth::resolve_veth_name`) and applies `rules` to it. Idempotent. On
    /// an error, whatever was enforced before still is, or the interface is closed.
    pub fn apply(
        &self,
        sys_root: &Path,
        container_pid: i64,
        address: &WorkloadAddress,
        rules: &[SecurityGroupRule],
    ) -> Result<(), ExecutorError> {
        let veth = resolve_veth_name(sys_root, container_pid)?;
        let interfaces = sys_root.join("sys/class/net");
        // The chains see only the ports of a bridge.
        if !interfaces.join(&veth).join("brport").exists() {
            return Err(ExecutorError::Engine(format!(
                "security groups need the workload's interface {veth} to be a bridge port, and it is not"
            )));
        }
        self.check_host()?;
        // Chains that let replies through were installed below, after the records were
        // forgotten. Forgetting them again would cut the workload's live connections.
        if !self.lets_replies_through(&veth) {
            self.run(&[&install_script(&veth, address, None)])?;
            forget_connections(self.runner.as_ref(), &address.ip.to_string())?;
        }
        self.run(&[&install_script(&veth, address, Some(rules))])?;

        // Only now: until the new rules are in, the old ones keep it closed.
        let old = self.chains("netdev");
        let own: Vec<String> = old
            .iter()
            .filter(|chain| OLD_CHAINS.iter().any(|p| **chain == format!("{p}{veth}")))
            .cloned()
            .collect();
        if !own.is_empty() {
            self.run(&[&delete_script("netdev", &own)])?;
        }

        let new = self.chains("bridge");
        for (family, chains, prefixes) in [
            ("netdev", old, OLD_CHAINS),
            ("bridge", new, Side::BOTH.map(Side::prefix)),
        ] {
            let gone: Vec<String> = chains
                .into_iter()
                .filter(|chain| {
                    prefixes
                        .iter()
                        .find_map(|prefix| chain.strip_prefix(prefix))
                        .is_some_and(|iface| !interfaces.join(iface).exists())
                })
                .collect();
            if gone.is_empty() {
                continue;
            }
            if let Err(error) = self.run(&[&delete_script(family, &gone)]) {
                tracing::warn!(%error, "the security rules of interfaces that are gone are still in the host's firewall");
            }
        }
        Ok(())
    }

    fn chain_has(&self, veth: &str, side: Side, found: impl Fn(&str) -> bool) -> bool {
        let chain = format!("{}{veth}", side.prefix());
        self.run(&["list", "chain", "bridge", TABLE_NAME, &chain])
            .is_ok_and(|text| text.lines().any(|line| found(line.trim())))
    }

    /// Whether both of the workload's chains have the rule for replies: they are
    /// whole, not flushed and not only closed.
    fn lets_replies_through(&self, veth: &str) -> bool {
        Side::BOTH
            .iter()
            .all(|side| self.chain_has(veth, *side, |line| line.contains("established")))
    }

    /// Whether both of the workload's chains are in the host kernel with the rule
    /// for replies and the final drop, and none of an earlier Agent's, which would cut its network. A
    /// flush of the host firewall removes the chains, and a flush of the table
    /// leaves them empty, which lets everything through. A failed `nft` counts as
    /// absent: applying the rules again is idempotent, and it reports the real
    /// error.
    pub fn is_in_place(&self, sys_root: &Path, container_pid: i64) -> Result<bool, ExecutorError> {
        let veth = resolve_veth_name(sys_root, container_pid)?;
        let old = |prefix: &&str| {
            let chain = format!("{prefix}{veth}");
            self.run(&["list", "chain", "netdev", TABLE_NAME, &chain])
                .is_ok()
        };
        Ok(self.lets_replies_through(&veth)
            && Side::BOTH
                .iter()
                .all(|side| self.chain_has(&veth, *side, |line| line == "drop"))
            && !OLD_CHAINS.iter().any(|prefix| old(&prefix)))
    }

    /// The chains of the table in `family`; none when nft cannot list it, which
    /// is how it says that there is no such table.
    fn chains(&self, family: &str) -> Vec<String> {
        self.run(&["list", "table", family, TABLE_NAME])
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.trim().strip_prefix("chain ")?.strip_suffix(" {"))
            .map(str::to_string)
            .collect()
    }

    fn run(&self, args: &[&str]) -> Result<String, ExecutorError> {
        self.nft(args).map_err(ExecutorError::Engine)
    }

    fn nft(&self, args: &[&str]) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        let output = self
            .runner
            .run("nft", &args)
            .map_err(|error| format!("run nft: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "nft failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};
    use std::sync::Mutex as StdMutex;

    const VETH: &str = "vethab12";
    const MAC: &str = "02:42:ac:11:00:02";
    const IP: &str = "172.17.0.2";

    /// A host firewall: it holds chains, and can refuse one kind of command.
    #[derive(Default)]
    struct FakeNft {
        calls: StdMutex<Vec<String>>,
        /// "family chain" of each chain there is.
        chains: StdMutex<Vec<String>>,
        /// Those of them that are closed: no replies.
        closed: StdMutex<Vec<String>>,
        /// The chains have no rules left.
        flushed: bool,
        /// A call that contains the first text fails with the second.
        refuses: Option<(&'static str, &'static str)>,
        /// `conntrack` fails with this text: `None` deletes something.
        conntrack_fails: StdMutex<Option<&'static str>>,
        no_conntrack: bool,
    }

    impl FakeNft {
        fn with(chains: &[&str]) -> Self {
            Self {
                chains: StdMutex::new(chains.iter().map(|chain| chain.to_string()).collect()),
                ..Default::default()
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }

        fn chains(&self) -> Vec<String> {
            self.chains.lock().expect("chains").clone()
        }

        /// What was done to the host, in order: "closed", "open" or a conntrack command.
        fn steps(&self) -> Vec<String> {
            self.calls()
                .iter()
                .filter_map(|call| match call {
                    call if call.starts_with("conntrack -D") => Some(call.clone()),
                    call if !call.starts_with("add table") => None,
                    call if call.contains("established") => Some("open".to_string()),
                    _ => Some("closed".to_string()),
                })
                .collect()
        }
    }

    impl CommandRunner for FakeNft {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<Output> {
            if program == "conntrack" {
                if self.no_conntrack {
                    return Err(std::io::ErrorKind::NotFound.into());
                }
                if args[0] == "--version" {
                    return Ok(Output {
                        status: ExitStatus::from_raw(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    });
                }
                let call = format!("conntrack {}", args.join(" "));
                self.calls.lock().expect("calls").push(call);
                let error = self
                    .conntrack_fails
                    .lock()
                    .expect("conntrack")
                    .unwrap_or("");
                return Ok(Output {
                    status: ExitStatus::from_raw(i32::from(!error.is_empty()) << 8),
                    stdout: Vec::new(),
                    stderr: error.as_bytes().to_vec(),
                });
            }
            assert_eq!(program, "nft");
            let call = args.join(" ");
            self.calls.lock().expect("calls").push(call.clone());
            let answer = |code: i32, stdout: String, stderr: &str| {
                Ok(Output {
                    status: ExitStatus::from_raw(code << 8),
                    stdout: stdout.into_bytes(),
                    stderr: stderr.as_bytes().to_vec(),
                })
            };
            if let Some((_, error)) = self.refuses.filter(|(text, _)| call.contains(text)) {
                return answer(1, String::new(), error);
            }
            let mut chains = self.chains.lock().expect("chains");
            if args[0] == "list" {
                let of_family = |chain: &&String| chain.starts_with(&format!("{} ", args[2]));
                let found = match args[1].as_str() {
                    "table" => chains.iter().any(|chain| of_family(&chain)),
                    _ => chains.contains(&format!("{} {}", args[2], args[4])),
                };
                if !found {
                    return answer(1, String::new(), "No such file or directory");
                }
                let mut text = format!("table {} {TABLE_NAME} {{\n", args[2]);
                for chain in chains.iter().filter(of_family) {
                    let name = chain.split(' ').nth(1).expect("a name");
                    let closed = self.closed.lock().expect("closed").contains(chain);
                    let rules = match (self.flushed, closed) {
                        (true, _) => "",
                        (false, true) => "\t\tdrop\n",
                        (false, false) => {
                            "\t\tether type ip ct state established,related accept\n\t\tdrop\n"
                        }
                    };
                    text += &format!("\tchain {name} {{\n{rules}\t}}\n");
                }
                return answer(0, text + "}\n", "");
            }
            if args[0] != "--check" {
                for line in args[0].lines() {
                    let words: Vec<&str> = line.split(' ').collect();
                    if words[1] != "chain" {
                        continue;
                    }
                    let chain = format!("{} {}", words[2], words[4]);
                    match words[0] {
                        "add" => {
                            let mut closed = self.closed.lock().expect("closed");
                            closed.retain(|kept| *kept != chain);
                            if !args[0].contains("established") {
                                closed.push(chain.clone());
                            }
                            if !chains.contains(&chain) {
                                chains.push(chain);
                            }
                        }
                        "delete" => chains.retain(|kept| *kept != chain),
                        _ => {}
                    }
                }
            }
            answer(0, String::new(), "")
        }
    }

    /// A host where process 42 has the interface `vethab12`, a port of a bridge.
    fn host() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path();
        let inside = root.join("proc/42/root/sys/class/net/eth0");
        let outside = root.join("sys/class/net").join(VETH);
        std::fs::create_dir_all(&inside).expect("mkdir");
        std::fs::create_dir_all(outside.join("brport")).expect("mkdir");
        std::fs::write(inside.join("iflink"), "17\n").expect("iflink");
        std::fs::write(outside.join("ifindex"), "17\n").expect("ifindex");
        directory
    }

    fn address() -> WorkloadAddress {
        WorkloadAddress::parse(MAC, IP).expect("address")
    }

    fn apply(nft: &Arc<FakeNft>, rules: &[SecurityGroupRule]) -> Result<(), ExecutorError> {
        SecurityGroupEnforcer::new(nft.clone()).apply(host().path(), 42, &address(), rules)
    }

    fn rule(
        direction: SecurityGroupDirection,
        protocol: SecurityGroupProtocol,
        ports: Option<(u16, u16)>,
        cidr: &str,
    ) -> SecurityGroupRule {
        SecurityGroupRule {
            direction,
            protocol,
            port_range_min: ports.map(|(min, _)| min),
            port_range_max: ports.map(|(_, max)| max),
            remote_ip_prefix: cidr.to_string(),
        }
    }

    /// The rules `script` puts in `chain`, in order.
    fn rules_in(script: &str, chain: &str) -> Vec<String> {
        let prefix = format!("add rule bridge {TABLE_NAME} {chain} ");
        script
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn no_rules_leave_arp_and_replies_and_drop_the_rest() {
        let script = install_script(VETH, &address(), Some(&[]));

        assert!(script.starts_with("add table bridge openinfra_sg\n"));
        for chain in [
            "from_vethab12 { type filter hook prerouting priority -100 ; policy accept ; }",
            "to_vethab12 { type filter hook postrouting priority 0 ; policy accept ; }",
        ] {
            assert!(script.contains(&format!("add chain bridge openinfra_sg {chain}\n")));
        }
        assert_eq!(
            rules_in(&script, "from_vethab12"),
            [
                "iifname != \"vethab12\" accept",
                "ether saddr != 02:42:ac:11:00:02 drop",
                "arp saddr ether 02:42:ac:11:00:02 arp saddr ip 172.17.0.2 accept",
                "ip saddr != 172.17.0.2 drop",
                "ether type ip ct state established,related accept",
                "drop",
            ]
        );
        assert_eq!(
            rules_in(&script, "to_vethab12"),
            [
                "oifname != \"vethab12\" accept",
                "ether type arp accept",
                "ether type ip ct state established,related accept",
                "drop",
            ]
        );
    }

    #[test]
    fn each_rule_is_in_the_chain_of_its_direction_before_the_final_drop() {
        use SecurityGroupDirection::{Egress, Ingress};
        use SecurityGroupProtocol::{Any, Icmp, Tcp, Udp};
        let rules = [
            rule(Egress, Tcp, Some((5000, 6000)), "0.0.0.0/0"),
            rule(Ingress, Tcp, Some((22, 22)), "198.51.100.0/24"),
            rule(Egress, Any, None, "10.0.0.0/8"),
            rule(Ingress, Icmp, None, "0.0.0.0/0"),
            rule(Ingress, Udp, Some((53, 53)), "10.0.0.0/8"),
        ];

        let script = install_script(VETH, &address(), Some(&rules));

        let from = rules_in(&script, "from_vethab12");
        assert_eq!(
            from[from.len() - 3..],
            [
                "tcp dport 5000-6000 ip daddr 0.0.0.0/0 accept",
                "ip daddr 10.0.0.0/8 accept",
                "drop",
            ]
        );
        let to = rules_in(&script, "to_vethab12");
        assert_eq!(
            to[to.len() - 4..],
            [
                "tcp dport 22-22 ip saddr 198.51.100.0/24 accept",
                "ip protocol icmp ip saddr 0.0.0.0/0 accept",
                "udp dport 53-53 ip saddr 10.0.0.0/8 accept",
                "drop",
            ]
        );
    }

    #[test]
    fn each_chain_is_flushed_before_its_rules_so_none_is_added_twice() {
        let script = install_script(VETH, &address(), Some(&[]));

        for chain in ["from_vethab12", "to_vethab12"] {
            let at = |text: String| script.find(&text).expect("in the script");
            let flushed = at(format!("flush chain bridge {TABLE_NAME} {chain}\n"));
            assert!(at(format!("add chain bridge {TABLE_NAME} {chain} ")) < flushed);
            assert!(flushed < at(format!("add rule bridge {TABLE_NAME} {chain} ")));
        }
    }

    #[test]
    fn the_new_rules_are_installed_before_the_old_chains_are_deleted() {
        let nft = Arc::new(FakeNft::with(&[
            "netdev sg_in_vethab12",
            "netdev sg_out_vethab12",
        ]));

        apply(&nft, &[]).expect("apply");

        let calls = nft.calls();
        let first = |text: &str| calls.iter().position(|call| call.contains(text));
        let installed = first("add rule bridge openinfra_sg from_").expect("installed");
        assert!(installed < first("delete chain netdev").expect("deleted"));
        assert_eq!(nft.chains(), ["bridge from_vethab12", "bridge to_vethab12"]);
    }

    #[test]
    fn a_failed_install_keeps_the_old_chains_and_is_reported() {
        let old = ["netdev sg_in_vethab12", "netdev sg_out_vethab12"];
        let nft = Arc::new(FakeNft {
            refuses: Some(("openinfra_sg from_", "Operation not permitted")),
            ..FakeNft::with(&old)
        });

        let error = apply(&nft, &[]).expect_err("the install fails");

        assert!(error.to_string().contains("Operation not permitted"));
        assert_eq!(nft.chains(), old);
        assert!(!nft.calls().iter().any(|call| call.contains("delete")));
    }

    #[test]
    fn an_old_chain_that_stays_is_an_error() {
        let nft = Arc::new(FakeNft {
            refuses: Some(("delete chain netdev", "Device or resource busy")),
            ..FakeNft::with(&["netdev sg_in_vethab12"])
        });

        let error = apply(&nft, &[]).expect_err("the workload is still cut off");

        assert!(error.to_string().contains("busy"));
    }

    const FORGET: [&str; 3] = [
        "conntrack -D -s 172.17.0.2",
        "conntrack -D -d 172.17.0.2",
        "conntrack -D -r 172.17.0.2",
    ];

    /// The interface is closed while the records go, so none is made again meanwhile.
    #[test]
    fn the_first_installation_forgets_the_address_between_closed_and_open() {
        let nft = Arc::new(FakeNft::default());

        apply(&nft, &[]).expect("apply");

        let mut steps = vec!["closed"];
        steps.extend(FORGET);
        steps.push("open");
        assert_eq!(nft.steps(), steps);
        assert_eq!(nft.chains(), ["bridge from_vethab12", "bridge to_vethab12"]);
    }

    #[test]
    fn a_re_application_forgets_nothing_so_live_connections_are_kept() {
        let nft = Arc::new(FakeNft::with(&[
            "bridge from_vethab12",
            "bridge to_vethab12",
        ]));

        apply(&nft, &[]).expect("apply");

        assert_eq!(nft.steps(), ["open"]);
    }

    /// While the rules were gone anybody could open a connection.
    #[test]
    fn rules_that_were_flushed_are_put_back_as_a_first_installation() {
        let nft = Arc::new(FakeNft {
            flushed: true,
            ..FakeNft::with(&["bridge from_vethab12", "bridge to_vethab12"])
        });

        apply(&nft, &[]).expect("apply");

        assert_eq!(nft.steps().len(), 5);
    }

    #[test]
    fn no_records_to_forget_is_not_an_error() {
        let nft = Arc::new(FakeNft::default());
        *nft.conntrack_fails.lock().expect("conntrack") =
            Some("conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.");

        apply(&nft, &[]).expect("apply");

        assert_eq!(nft.steps().last().map(String::as_str), Some("open"));
    }

    /// A workload that already runs (its rules were flushed, say) is closed until the records are
    /// gone, is reported as not in place, and opens at the next application that succeeds.
    #[test]
    fn a_failed_forget_leaves_the_interface_closed_until_it_succeeds() {
        let nft = Arc::new(FakeNft::default());
        *nft.conntrack_fails.lock().expect("conntrack") =
            Some("conntrack v1.4.8 (conntrack-tools): Operation not permitted");

        let error = apply(&nft, &[]).expect_err("refused").to_string();

        assert!(error.contains("could not forget the connections of 172.17.0.2"));
        assert_eq!(nft.steps(), ["closed", FORGET[0]]);
        let enforcer = SecurityGroupEnforcer::new(nft.clone());
        assert!(!enforcer.is_in_place(host().path(), 42).expect("an answer"));

        *nft.conntrack_fails.lock().expect("conntrack") = None;
        apply(&nft, &[]).expect("apply");
        assert_eq!(nft.steps().last().map(String::as_str), Some("open"));
        assert!(enforcer.is_in_place(host().path(), 42).expect("an answer"));
    }

    #[test]
    fn a_host_without_the_conntrack_command_is_refused_and_nothing_changes() {
        let nft = Arc::new(FakeNft {
            no_conntrack: true,
            ..Default::default()
        });

        let error = apply(&nft, &[]).expect_err("refused").to_string();

        assert!(error.contains("package conntrack"), "{error}");
        assert!(nft.calls().is_empty());
    }

    #[test]
    fn a_host_without_bridge_connection_tracking_is_refused_and_nothing_changes() {
        let old = ["netdev sg_in_vethab12", "netdev sg_out_vethab12"];
        let nft = Arc::new(FakeNft {
            // What nft 1.0.9 answers on a kernel without the module.
            refuses: Some(("ct state", "Error: Could not process rule: Protocol error")),
            ..FakeNft::with(&old)
        });

        let error = apply(&nft, &[]).expect_err("refused").to_string();

        assert!(
            error.contains("security groups are refused on this host"),
            "{error}"
        );
        assert!(error.contains("CONFIG_NF_CONNTRACK_BRIDGE"), "{error}");
        assert!(error.contains("Protocol error"), "{error}");
        assert_eq!(nft.chains(), old);
        let calls = nft.calls();
        assert_eq!(calls.len(), 1, "only the check ran: {calls:?}");
        assert!(calls[0].starts_with("--check "));
    }

    #[test]
    fn the_chains_of_gone_interfaces_are_removed_and_no_others() {
        let nft = Arc::new(FakeNft::with(&[
            "netdev sg_in_vethgone",
            "bridge from_vethgone",
            "bridge to_vethgone",
            "bridge from_vethlive",
            "bridge someone_elses",
        ]));
        let host = host();
        std::fs::create_dir(host.path().join("sys/class/net/vethlive")).expect("mkdir");

        SecurityGroupEnforcer::new(nft.clone())
            .apply(host.path(), 42, &address(), &[])
            .expect("apply");

        assert_eq!(
            nft.chains(),
            [
                "bridge from_vethlive",
                "bridge someone_elses",
                "bridge from_vethab12",
                "bridge to_vethab12",
            ]
        );
    }

    #[test]
    fn the_rules_are_in_place_only_with_both_new_chains_and_no_old_one() {
        let host = host();
        let new = ["bridge from_vethab12", "bridge to_vethab12"];
        for (chains, expected) in [
            (new.to_vec(), true),
            (vec![], false),
            (new[..1].to_vec(), false),
            ([&new[..], &["netdev sg_out_vethab12"]].concat(), false),
        ] {
            let enforcer = SecurityGroupEnforcer::new(Arc::new(FakeNft::with(&chains)));
            let found = enforcer.is_in_place(host.path(), 42).expect("an answer");
            assert_eq!(found, expected, "{chains:?}");
        }
    }

    #[test]
    fn chains_that_were_flushed_are_not_in_place() {
        let nft = FakeNft {
            flushed: true,
            ..FakeNft::with(&["bridge from_vethab12", "bridge to_vethab12"])
        };
        let enforcer = SecurityGroupEnforcer::new(Arc::new(nft));

        assert!(!enforcer.is_in_place(host().path(), 42).expect("an answer"));
    }

    #[test]
    fn an_interface_that_is_not_a_bridge_port_is_refused() {
        let host = host();
        std::fs::remove_dir(host.path().join("sys/class/net/vethab12/brport")).expect("rmdir");
        let nft = Arc::new(FakeNft::default());

        let error = SecurityGroupEnforcer::new(nft.clone())
            .apply(host.path(), 42, &address(), &[])
            .expect_err("no chain would see its frames");

        assert!(error.to_string().contains("bridge port"));
        assert!(nft.calls().is_empty());
    }

    #[test]
    fn apply_fails_when_veth_cannot_be_resolved_and_never_shells_out() {
        let nft = Arc::new(FakeNft::default());

        let result =
            SecurityGroupEnforcer::new(nft.clone()).apply(host().path(), 9999, &address(), &[]);

        assert!(result.is_err());
        assert!(nft.calls().is_empty());
    }

    #[test]
    fn only_a_mac_and_an_ipv4_address_reach_the_script() {
        for (mac, ip) in [
            ("", IP),
            ("02:42:ac:11:00", IP),
            ("02:42:ac:11:00:02 accept", IP),
            (MAC, ""),
            (MAC, "172.17.0.2 accept"),
            (MAC, "fd00::2"),
        ] {
            assert!(WorkloadAddress::parse(mac, ip).is_err(), "{mac:?} {ip:?}");
        }
    }
}
