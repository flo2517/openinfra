//! ADR-079: the default network isolation policy of workload containers.
//!
//! Workload containers sit on one dedicated bridge with a fixed interface
//! name. A static nftables table, keyed on that name, refuses traffic from it
//! to the host and to non-public addresses, IPv4 and IPv6. The table is
//! loaded on the Docker host (`openinfra-agent network-policy apply`); the
//! Agent never assumes it is there and checks it from a probe container
//! before starting a workload.

use std::net::IpAddr;
use std::str::FromStr;

/// The workload bridge's host interface name (at most 15 bytes).
pub const BRIDGE_NAME: &str = "oinfra0";

/// Every workload bridge's name starts with this, and the policy applies to
/// all of them.
pub const BRIDGE_PREFIX: &str = "oinfra";

/// How many tenants one host can give a network of their own. It keeps the
/// Agent well under the ~31 networks Docker's default address pools hold.
pub const TENANT_BRIDGES: usize = 16;

/// The bridge of tenant network `slot` (below [`TENANT_BRIDGES`]).
pub fn tenant_bridge(slot: usize) -> String {
    format!("{BRIDGE_PREFIX}{}", slot + 1)
}

/// The nftables table the policy lives in.
pub const TABLE_NAME: &str = "openinfra_isolation";

/// A documentation address (RFC 5737) the policy always refuses, first: a
/// probe that gets "unreachable" from it knows the forward chain is loaded.
pub const FORWARD_CANARY: &str = "192.0.2.1";

/// The port the policy always refuses on the host, first: the same proof for
/// the input chain.
pub const PROBE_PORT: u16 = 9;

/// Non-public IPv4 ranges (the table applied to mailbox locators), plus the
/// one cloud platform service that uses a public address. No entry overlaps
/// another: nftables rejects overlapping set elements.
const BLOCKED_V4: [&str; 15] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const BLOCKED_V6: [&str; 9] = [
    "::/127",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

/// An `address/prefix` an operator opens to workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    address: IpAddr,
    prefix: u8,
}

impl FromStr for Cidr {
    type Err = String;

    /// Strict: the value becomes nftables source, so nothing but an address
    /// and a decimal prefix length gets through.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || format!("{value:?} is not an address/prefix CIDR");
        let (address, prefix) = value.split_once('/').ok_or_else(invalid)?;
        let address = IpAddr::from_str(address).map_err(|_| invalid())?;
        if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err(invalid());
        }
        Ok(Self { address, prefix })
    }
}

fn family(address: IpAddr) -> &'static str {
    if address.is_ipv4() {
        "ip"
    } else {
        "ip6"
    }
}

/// The resolvers named by a `resolv.conf`, loopback ones excluded: Docker
/// reaches those from the host itself, not through the workload bridge.
pub fn resolvers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next())
                .flatten()
        })
        .filter_map(|word| IpAddr::from_str(word).ok())
        .filter(|address| !address.is_loopback() && !address.is_unspecified())
        .collect()
}

/// The whole policy as an nftables script. Loading it with `nft -f` replaces
/// the previous table in one transaction. `allow` opens ranges to workloads,
/// both on the host and beyond it; `dns` opens port 53 only.
pub fn ruleset(allow: &[Cidr], dns: &[IpAddr]) -> String {
    ruleset_with_legacy_vm_chain(allow, dns, None)
}

/// `vm_uids` is the id range the VMs' VMMs run as. A VMM runs on the host, so the workload
/// rules for containers do not cover it: its own traffic is refused by uid. A guest reaches the host
/// only through its tap, which the forward and input rules already refuse.
/// The shared table never carries a VM rule of its own: each Agent's VM rule is in its own table
/// (`vm_table_script`). `legacy_vm_uids` is only the rule an older watcher left in this table, kept
/// by `legacy_vm_range` until that Agent's table is loaded.
pub fn ruleset_with_legacy_vm_chain(
    allow: &[Cidr],
    dns: &[IpAddr],
    legacy_vm_uids: Option<(u32, u32)>,
) -> String {
    let mut shared = vec!["ct state established,related accept".to_string()];
    for server in dns {
        shared.push(format!(
            "meta l4proto {{ tcp, udp }} {} daddr {server} th dport 53 accept",
            family(*server)
        ));
    }
    for cidr in allow {
        shared.push(format!(
            "{} daddr {}/{} accept",
            family(cidr.address),
            cidr.address,
            cidr.prefix
        ));
    }
    let reject = "reject with icmpx admin-prohibited";

    let mut forward = vec![format!("ip daddr {FORWARD_CANARY} {reject}")];
    // Workloads of one tenant share a bridge and reach each other on it.
    // Anything else from a workload bridge to a workload bridge is refused,
    // before the operator's ranges can open it.
    forward.extend((0..TENANT_BRIDGES).map(|slot| {
        let bridge = tenant_bridge(slot);
        format!("iifname \"{bridge}\" oifname \"{bridge}\" accept")
    }));
    forward.push(format!("oifname \"{BRIDGE_PREFIX}*\" {reject}"));
    forward.extend(shared.clone());
    forward.push(format!("ip daddr {{ {} }} {reject}", BLOCKED_V4.join(", ")));
    forward.push(format!(
        "ip6 daddr {{ {} }} {reject}",
        BLOCKED_V6.join(", ")
    ));

    // Everything addressed to the host is refused, whatever the address.
    let mut input = vec![format!("tcp dport {PROBE_PORT} {reject}")];
    input.extend(shared);
    // Without these a bridge with IPv6 could not resolve its own gateway, and
    // lose the internet with it.
    input.push("icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept".to_string());
    input.push(reject.to_string());

    let chain = |name: &str, rules: &[String]| {
        format!(
            "  chain {name} {{\n    type filter hook {name} priority filter - 10; policy accept;\n    \
             iifname != \"{BRIDGE_PREFIX}*\" return\n    {}\n  }}\n",
            rules.join("\n    ")
        )
    };
    let output = legacy_vm_uids
        .map(|(first, last)| {
            format!(
                "  chain output {{\n    type filter hook output priority filter - 10; policy accept;\n    \
                 meta skuid {first}-{last} {reject}\n  }}\n"
            )
        })
        .unwrap_or_default();
    format!(
        "table inet {TABLE_NAME}\ndelete table inet {TABLE_NAME}\ntable inet {TABLE_NAME} {{\n{}{}{}}}\n",
        chain("forward", &forward),
        chain("input", &input),
        output
    )
}

/// The rule that keeps the workloads of the shared bridge apart whatever the host's bridge settings: the chains
/// of [`ruleset`] see traffic inside one bridge only while the kernel hands bridged packets to them. It is a
/// script of its own, since a kernel that cannot match a bridge's name refuses the whole script that asks for it.
/// It comes after those chains, which answer "unreachable" where they can.
pub fn shared_bridge_script() -> String {
    format!(
        "table bridge {TABLE_NAME}\ndelete table bridge {TABLE_NAME}\ntable bridge {TABLE_NAME} {{\n  \
         chain forward {{\n    type filter hook forward priority 10; policy accept;\n    \
         meta ibrname \"{BRIDGE_NAME}\" meta obrname \"{BRIDGE_NAME}\" drop\n  }}\n}}\n"
    )
}

/// The same policy, whose first canary is dropped in silence: it protects as before, and the Agent's probe no
/// longer confirms it, so no workload starts. For a host that does not keep neighbours apart.
pub fn unconfirmed(ruleset: &str) -> String {
    ruleset.replacen(
        &format!("ip daddr {FORWARD_CANARY} reject with icmpx admin-prohibited"),
        &format!("ip daddr {FORWARD_CANARY} drop"),
        1,
    )
}

/// The prefix of the table that holds one Agent's VM rule. Each table is named by its range, so
/// two Agents of different ranges on one host keep separate rules.
pub const VM_TABLE_PREFIX: &str = "openinfra_vm_";

/// The name of the table holding the VM rule for the range `first`-`last`.
pub fn vm_table_name(first: u32, last: u32) -> String {
    format!("{VM_TABLE_PREFIX}{first}_{last}")
}

/// The script that loads an Agent's VM table: it is declared, deleted and declared again in one
/// nft run, so the rule is never absent in between, and only the owning Agent runs it.
pub fn vm_table_script(first: u32, last: u32) -> String {
    let name = vm_table_name(first, last);
    format!(
        "table inet {name}\ndelete table inet {name}\ntable inet {name} {{\n  chain output {{\n    \
         type filter hook output priority filter - 10; policy accept;\n    \
         meta skuid {first}-{last} reject with icmpx admin-prohibited\n  }}\n}}\n"
    )
}

/// The range of a VM table name: exactly `openinfra_vm_<first>_<last>` in family inet. The per-slot
/// guard tables (`openinfra_vm_<slot>` and `openinfra_vm_<slot>_nat`, the NAT one in family ip) do not match.
pub fn vm_table_range(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix(VM_TABLE_PREFIX)?;
    let (first, last) = rest.split_once('_')?;
    if first.is_empty()
        || last.is_empty()
        || !first
            .bytes()
            .chain(last.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((first.parse().ok()?, last.parse().ok()?))
}

/// The VM tables in the output of `nft list tables`: `table inet <name>` lines of VM table names.
pub fn vm_table_names_in(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["table", "inet", name] if vm_table_range(name).is_some() => {
                    Some((*name).to_string())
                }
                _ => None,
            }
        })
        .collect()
}

/// Whether the listing of `nft list tables` has the table `name` in family inet.
pub fn table_in(listing: &str, name: &str) -> bool {
    listing
        .lines()
        .any(|line| line.split_whitespace().eq(["table", "inet", name]))
}

/// The range of the VM rule an older watcher left in the shared table, read from its output chain
/// (`meta skuid <first>-<last>`). None when the listing has no such rule.
pub fn legacy_rule_range_in(shared_table: &str) -> Option<(u32, u32)> {
    shared_table.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        while let Some(word) = words.next() {
            if word == "skuid" {
                let (first, last) = words.next()?.split_once('-')?;
                return Some((first.parse().ok()?, last.parse().ok()?));
            }
        }
        None
    })
}

/// The VM range the shared table keeps for an older watcher's rule (`old`). The rule is kept only
/// until the VM table of exactly that range is loaded (`own_table_loaded`), and an unreadable
/// answer refuses the load (Err): a rule is never dropped while nft cannot say.
#[allow(clippy::result_unit_err)] // the unreadable answer carries no reason: the caller refuses the load
pub fn legacy_vm_range(
    old: Option<(u32, u32)>,
    own_table_loaded: Result<bool, ()>,
) -> Result<Option<(u32, u32)>, ()> {
    let Some(range) = old else {
        return Ok(None);
    };
    Ok(if own_table_loaded? { None } else { Some(range) })
}

/// The probe's exit code when the host itself answered on [`PROBE_PORT`], open or refused. The policy refuses
/// that port before anything else can answer, so this proves that it is not loaded. Every other failure, a
/// silence or a probe that was killed included, proves nothing.
pub const POLICY_GONE_EXIT: i64 = 4;

/// What the probe container runs. Exit 0 means both chains refused it the way
/// this policy does: an open port, a closed one ("refused"), a silent drop by
/// some other firewall or a missing route ("network is unreachable") all fail.
/// `-v` is there twice: BusyBox's `nc` prints nothing for a refused connection when it is there once.
pub fn probe_script() -> String {
    format!(
        "gw=$(ip route | awk '/^default/{{print $3; exit}}'); [ -n \"$gw\" ] || exit 3; \
         for t in \"$gw\" {FORWARD_CANARY}; do \
         case \"$(nc -v -v -w 3 \"$t\" {PROBE_PORT} </dev/null 2>&1)\" in \
         *'No route to host'*|*'Host is unreachable'*) ;; \
         *'Connection refused'*|*' open'*) [ \"$t\" != \"$gw\" ] || exit {POLICY_GONE_EXIT}; exit 1 ;; \
         *) exit 1 ;; esac; done"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(value: &str) -> Cidr {
        value.parse().expect("cidr")
    }

    #[test]
    fn cidr_parsing_is_strict() {
        assert!("10.0.0.0/8".parse::<Cidr>().is_ok());
        assert!("fd00::/8".parse::<Cidr>().is_ok());
        for bad in [
            "",
            "10.0.0.1",
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.0/+8",
            "10.0.0.0/8 accept",
            "10.0.0.0/8; flush ruleset",
            "host/8",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn metadata_private_and_link_local_ranges_are_refused_in_both_families() {
        let script = ruleset(&[], &[]);
        for range in [
            "169.254.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "fc00::/7",
            "fe80::/10",
        ] {
            assert!(script.contains(range), "{range}");
        }
        assert!(script.contains("type filter hook input"));
        assert!(script.contains("type filter hook forward"));
        assert!(script.contains("icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept"));
    }

    #[test]
    fn a_workload_bridge_reaches_only_itself() {
        let script = ruleset(&[cidr("172.16.0.0/12")], &[]);
        let at = |needle: &str| script.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(script.contains("iifname != \"oinfra*\" return"));
        assert!(at("iifname \"oinfra1\" oifname \"oinfra1\" accept") < at("oifname \"oinfra*\""));
        assert!(script.contains("iifname \"oinfra16\" oifname \"oinfra16\" accept"));
        assert!(!script.contains("iifname \"oinfra0\" oifname \"oinfra0\" accept"));
        assert!(at("oifname \"oinfra*\" reject") < at("ip daddr 172.16.0.0/12 accept"));
    }

    #[test]
    fn operator_ranges_come_after_the_canaries_and_before_the_refusal() {
        let script = ruleset(&[cidr("192.168.1.20/32"), cidr("fd00:1::/64")], &[]);
        let at = |needle: &str| script.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("ip daddr 192.0.2.1 reject") < at("ip daddr 192.168.1.20/32 accept"));
        assert!(at("ip daddr 192.168.1.20/32 accept") < at("ip daddr { "));
        assert!(script.contains("ip6 daddr fd00:1::/64 accept"));
    }

    /// Real packets, in a network namespace of its own that has no Docker rule at all: a "host" with the
    /// shared bridge, two workloads on it, and a second machine with a private and a public address.
    /// Needs root, `unshare`, `ip`, `nft` and `python3`. Without them it says why and returns;
    /// `OPENINFRA_REQUIRE_NETNS_TESTS=1` turns that skip into a failure.
    #[test]
    fn the_policy_alone_keeps_workloads_apart_and_off_the_host() {
        const SCRIPT: &str = r#"
set -e
mount -t sysfs sysfs /sys
ip link set lo up
ip link add oinfra0 type bridge
ip addr add 172.30.0.1/24 dev oinfra0
ip link set oinfra0 up
pids=
trap 'kill $pids 2>/dev/null' EXIT
machine() {
  unshare --net sleep 60 & pid=$!
  pids="$pids $pid"
  while [ "$(readlink /proc/$pid/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.05; done
}
serve() { nsenter -t "$1" -n python3 -m http.server 8080 --bind 0.0.0.0 >/dev/null 2>&1 & pids="$pids $!"; }
for n in 2 3; do
  machine
  ip link add veth$n type veth peer name eth0 netns $pid
  ip link set veth$n master oinfra0 up
  nsenter -t $pid -n sh -ec "ip addr add 172.30.0.$n/24 dev eth0; ip link set eth0 up; ip route add default via 172.30.0.1"
  eval "workload$n=$pid"
done
machine
ip link add out type veth peer name eth0 netns $pid
ip addr add 10.9.0.1/24 dev out
ip link set out up
nsenter -t $pid -n sh -ec 'ip link set lo up; ip addr add 10.9.0.2/24 dev eth0; ip addr add 8.9.9.9/32 dev lo
  ip link set eth0 up; ip route add default via 10.9.0.1'
ip route add 8.9.9.9/32 via 10.9.0.2
echo 1 > /proc/sys/net/ipv4/ip_forward
serve $pid
serve $workload3
python3 -m http.server 8080 --bind 0.0.0.0 >/dev/null 2>&1 & pids="$pids $!"
look() {
  nsenter -t $workload2 -n python3 - "$1" <<'PY'
import socket, sys, time
found = []
targets = (("neighbour", "172.30.0.3"), ("host", "172.30.0.1"), ("private", "10.9.0.2"), ("public", "8.9.9.9"))
def answers(address):
    try:
        socket.create_connection((address, 8080), 1).close()
        return True
    except OSError:
        return False
if sys.argv[1] == "none":
    # The baseline is taken only once every server answers: a server that starts late is not a missing target.
    for name, address in targets:
        end = time.time() + 30
        while not answers(address) and time.time() < end:
            time.sleep(0.1)
        if not answers(address):
            print(f"{name} did not answer on {address}:8080 within 30 s", file=sys.stderr)
for name, address in targets:
    for _ in range(20 if sys.argv[1] == "none" else 1):
        try:
            socket.create_connection((address, 8080), 1).close()
            found.append(name)
            break
        except OSError:
            time.sleep(0.1)
print(sys.argv[1], *found)
PY
}
look none
nft -f "$POLICY"
# As Docker sets it for a bridge whose containers are kept apart.
echo 1 > /proc/sys/net/bridge/bridge-nf-call-iptables
look on
# The neighbours stay apart with that setting off too, where the kernel can match a bridge's name.
echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables
if nft -f "$BRIDGE" 2>/dev/null; then look off; else echo "off: not supported"; fi
nft -f "$UNCONFIRMED"
nft list table inet openinfra_isolation | grep -c 'ip daddr 192.0.2.1 drop'
"#;
        let policy = tempfile::NamedTempFile::new().expect("file");
        std::fs::write(policy.path(), ruleset(&[], &[])).expect("write");
        let bridge = tempfile::NamedTempFile::new().expect("file");
        std::fs::write(bridge.path(), shared_bridge_script()).expect("write");
        let silent = tempfile::NamedTempFile::new().expect("file");
        std::fs::write(silent.path(), unconfirmed(&ruleset(&[], &[]))).expect("write");
        let output = std::process::Command::new("unshare")
            .args(["--mount", "--net", "bash", "-c", SCRIPT])
            .env("POLICY", policy.path())
            .env("BRIDGE", bridge.path())
            .env("UNCONFIRMED", silent.path())
            .output();
        let (seen, errors) = match &output {
            Ok(output) => (
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ),
            Err(error) => (String::new(), error.to_string()),
        };
        // The first line, with no policy, shows that every target answers.
        if !seen.starts_with("none neighbour host private public\n") {
            assert!(
                std::env::var_os("OPENINFRA_REQUIRE_NETNS_TESTS").is_none(),
                "this test must run here: {seen}{errors}"
            );
            eprintln!("skipped: no namespace of its own for the test: {errors}");
            return;
        }
        let off = if seen.contains("off: not supported") {
            eprintln!("this kernel cannot match a bridge's name: the setting alone keeps neighbours apart");
            "off: not supported"
        } else {
            "off public"
        };
        assert_eq!(
            seen,
            format!("none neighbour host private public\non public\n{off}\n1\n"),
            "{errors}"
        );
    }

    #[test]
    fn resolvers_are_opened_on_port_53_only() {
        let found = resolvers(
            "# comment\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nsearch lan\nnameserver ::1\n",
        );
        assert_eq!(found, vec!["192.168.1.1".parse::<IpAddr>().expect("ip")]);
        assert!(ruleset(&[], &found)
            .contains("meta l4proto { tcp, udp } ip daddr 192.168.1.1 th dport 53 accept"));
    }
}

#[cfg(test)]
mod vm_uid_tests {
    use super::*;

    // the VMMs' uid range is refused on the output chain; without the range there is no such chain.
    #[test]
    fn the_vm_uid_range_is_refused_on_output_and_absent_without_it() {
        let with = ruleset_with_legacy_vm_chain(&[], &[], Some((1_500_000_000, 1_500_000_063)));
        assert!(with.contains("chain output"));
        assert!(
            with.contains("meta skuid 1500000000-1500000063 reject with icmpx admin-prohibited")
        );
        assert!(!ruleset(&[], &[]).contains("chain output"));
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

#[cfg(test)]
mod vm_table_tests {
    use super::*;

    #[test]
    fn a_vm_table_is_named_by_its_range_and_holds_the_skuid_rule_only() {
        assert_eq!(vm_table_name(61000, 61063), "openinfra_vm_61000_61063");
        let script = vm_table_script(61000, 61063);
        assert!(script.contains("table inet openinfra_vm_61000_61063\n"));
        assert!(script.contains("meta skuid 61000-61063 reject with icmpx admin-prohibited"));
        // declared, deleted, declared: one nft run replaces the table without a moment without the rule.
        assert_eq!(
            script
                .matches("table inet openinfra_vm_61000_61063")
                .count(),
            3
        );
    }

    #[test]
    fn the_vm_tables_are_found_in_the_listing() {
        let listing = "table inet openinfra_isolation\ntable inet openinfra_vm_61000_61063\ntable inet openinfra_vm_70000_70063\n";
        assert_eq!(
            vm_table_names_in(listing),
            vec!["openinfra_vm_61000_61063", "openinfra_vm_70000_70063"]
        );
        assert!(vm_table_names_in("table inet openinfra_isolation\n").is_empty());
    }

    // The per-slot guards (openinfra_vm_3 and openinfra_vm_3_nat, the NAT one in family ip) are not VM tables.
    #[test]
    fn the_guard_tables_are_not_vm_tables() {
        let listing = "table ip openinfra_vm_3\ntable ip openinfra_vm_3_nat\ntable inet openinfra_vm_3_nat\ntable inet openinfra_vm_61000_61063\n";
        assert_eq!(vm_table_names_in(listing), vec!["openinfra_vm_61000_61063"]);
        assert_eq!(vm_table_range("openinfra_vm_3"), None);
        assert_eq!(vm_table_range("openinfra_vm_3_nat"), None);
        assert_eq!(
            vm_table_range("openinfra_vm_61000_61063"),
            Some((61000, 61063))
        );
        assert!(table_in(
            "table inet openinfra_vm_61000_61063\n",
            "openinfra_vm_61000_61063"
        ));
        assert!(!table_in(
            "table ip openinfra_vm_61000_61063\n",
            "openinfra_vm_61000_61063"
        ));
    }

    // VH82: the old shared rule's range is read from the loaded table, not guessed from the environment.
    #[test]
    fn the_old_rule_range_is_read_from_the_shared_table() {
        let old = "table inet openinfra_isolation {\n  chain output {\n    meta skuid 61000-61063 reject with icmpx admin-prohibited\n  }\n}\n";
        assert_eq!(legacy_rule_range_in(old), Some((61000, 61063)));
        assert_eq!(
            legacy_rule_range_in("table inet openinfra_isolation {}\n"),
            None
        );
    }

    #[test]
    fn the_old_rule_is_kept_until_the_table_of_its_own_range_is_loaded() {
        let range = Some((61000, 61063));
        // no old rule: nothing to keep, whatever the tables
        assert_eq!(legacy_vm_range(None, Ok(false)), Ok(None));
        assert_eq!(legacy_vm_range(None, Err(())), Ok(None));
        // an old rule and its own table not loaded yet: kept
        assert_eq!(legacy_vm_range(range, Ok(false)), Ok(range));
        // its own table loaded: the shared table keeps no VM rule
        assert_eq!(legacy_vm_range(range, Ok(true)), Ok(None));
        // nft cannot say: the load is refused rather than dropping a VM's protection
        assert_eq!(legacy_vm_range(range, Err(())), Err(()));
    }
}
