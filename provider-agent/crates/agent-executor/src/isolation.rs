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

/// The names of the VM tables in the output of `nft list tables`.
pub fn vm_table_names_in(listing: &str) -> Vec<String> {
    listing
        .split_whitespace()
        .filter(|word| word.starts_with(VM_TABLE_PREFIX))
        .map(str::to_string)
        .collect()
}

/// The VM range the shared table keeps for an older watcher's rule. A watcher started with a range
/// keeps it only while no Agent has loaded its own VM table (`vm_tables`: whether any is loaded,
/// or Err when nft cannot say). Once one is loaded the shared table keeps none, so a watcher never
/// removes a VM rule of its own; without a range there is nothing to keep.
pub fn legacy_vm_range(
    range: Option<(u32, u32)>,
    vm_tables: Result<bool, ()>,
) -> Option<(u32, u32)> {
    match (range?, vm_tables) {
        (_, Ok(true)) => None,
        (range, Ok(false) | Err(())) => Some(range),
    }
}

/// What the probe container runs. Exit 0 means both chains refused it the way
/// this policy does: an open port, a closed one ("refused"), a silent drop by
/// some other firewall or a missing route ("network is unreachable") all fail.
pub fn probe_script() -> String {
    format!(
        "gw=$(ip route | awk '/^default/{{print $3; exit}}'); [ -n \"$gw\" ] || exit 3; \
         for t in {FORWARD_CANARY} \"$gw\"; do \
         case \"$(nc -v -w 3 \"$t\" {PROBE_PORT} </dev/null 2>&1)\" in \
         *'No route to host'*|*'Host is unreachable'*) ;; *) exit 1 ;; esac; done"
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

/// The environment variable that names the file the applied allow list is saved in.
pub const ALLOW_FILE_ENV: &str = "OPENINFRA_AGENT_ISOLATION_ALLOW_FILE";

/// Where the list the shared table was last applied with is saved, unless the environment says
/// otherwise. `network-policy apply` writes it; the Agent reads it to load the table again.
pub fn allow_file() -> std::path::PathBuf {
    std::env::var(ALLOW_FILE_ENV)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/var/lib/openinfra-vm/isolation-allow.json"))
}

/// Saves the list a table was applied with: written whole to a file of its own, owner-only, then
/// renamed into place, so a reader sees the old list or the new one, never a part.
pub fn save_allow(path: &std::path::Path, allow: &[Cidr]) -> std::io::Result<()> {
    use std::io::Write as _;
    let text = serde_json::json!({
        "allow": allow.iter().map(|cidr| cidr.to_string()).collect::<Vec<_>>(),
    })
    .to_string();
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("the allow file has no folder"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Reads the saved list. The file must be a plain file, owned by `owner` when one is given, and
/// not writable by group or others: anything else is refused, and the table is not loaded again
/// with a list nobody can vouch for.
pub fn load_allow(path: &std::path::Path, owner: Option<u32>) -> Result<Vec<Cidr>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|error| format!("the allow file {} cannot be read: {error}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "the allow file {} is not a plain file",
            path.display()
        ));
    }
    if let Some(owner) = owner {
        if meta.uid() != owner {
            return Err(format!(
                "the allow file {} is not owned by uid {owner}",
                path.display()
            ));
        }
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "the allow file {} is writable by group or others",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("the allow file {} cannot be read: {error}", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| format!("the allow file is not JSON: {error}"))?;
    let entries = value
        .get("allow")
        .and_then(|entries| entries.as_array())
        .ok_or_else(|| "the allow file has no `allow` list".to_string())?;
    entries
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .ok_or_else(|| "an allow entry is not text".to_string())
                .and_then(|text| text.parse::<Cidr>())
        })
        .collect()
}

#[cfg(test)]
mod allow_file_tests {
    use super::*;

    #[test]
    fn a_saved_list_reads_back_whole() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("allow.json");
        let allow: Vec<Cidr> = vec![
            "10.1.0.0/16".parse().expect("cidr"),
            "192.168.1.20/32".parse().expect("cidr"),
        ];
        save_allow(&path, &allow).expect("save");
        let back = load_allow(&path, None).expect("load");
        assert_eq!(
            back.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            vec!["10.1.0.0/16", "192.168.1.20/32"]
        );
    }

    #[test]
    fn a_file_writable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("allow.json");
        save_allow(&path, &[]).expect("save");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        assert!(load_allow(&path, None).is_err());
    }

    #[test]
    fn a_file_that_is_not_the_saved_list_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("allow.json");
        std::fs::write(&path, "{\"allow\": [\"10.0.0.0/8; flush ruleset\"]}").expect("write");
        assert!(load_allow(&path, None).is_err());
        std::fs::write(&path, "not json").expect("write");
        assert!(load_allow(&path, None).is_err());
    }

    #[test]
    fn a_file_with_another_owner_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("allow.json");
        save_allow(&path, &[]).expect("save");
        assert!(load_allow(&path, Some(u32::MAX)).is_err());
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

    #[test]
    fn the_legacy_rule_is_kept_only_while_no_vm_table_is_loaded() {
        let range = Some((61000, 61063));
        // no range: nothing to keep, whatever the tables
        assert_eq!(legacy_vm_range(None, Ok(false)), None);
        assert_eq!(legacy_vm_range(None, Err(())), None);
        // a range and no VM table yet (an upgraded host): the old rule is kept until the Agent's table is in
        assert_eq!(legacy_vm_range(range, Ok(false)), range);
        // a VM table is loaded: the shared table keeps no VM rule
        assert_eq!(legacy_vm_range(range, Ok(true)), None);
        // nft cannot say: keep the old rule rather than drop a VM's protection
        assert_eq!(legacy_vm_range(range, Err(())), range);
    }
}
