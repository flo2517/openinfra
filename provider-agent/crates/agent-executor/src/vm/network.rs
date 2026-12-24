//! VM addresses (ADR-079 amendment 1): the operator's `OPENINFRA_AGENT_VM_SUBNET` is split
//! into one /30 per VM slot. Each VM gets its own tap and its own /30, so guests share no
//! network segment: the Agent's end of the pair is the gateway, the guest's end its address.

use std::net::Ipv4Addr;

use std::path::Path;

use crate::ExecutorError;

/// Smallest and largest prefix the operator's subnet may have.
const MIN_SUBNET_PREFIX: u8 = 16;
const MAX_SUBNET_PREFIX: u8 = 28;

/// One VM's addresses, from its own /30.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmAddresses {
    /// The Agent's end of the pair: the guest's gateway, on its tap.
    pub gateway: Ipv4Addr,
    /// The guest's address.
    pub guest: Ipv4Addr,
    /// The prefix of the /30 both ends sit in.
    pub prefix: u8,
}

/// The operator's subnet, split by slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSubnet {
    network: Ipv4Addr,
    prefix: u8,
}

impl VmSubnet {
    /// Parses `a.b.c.d/len`, requires a host-aligned network address, and checks that the
    /// subnet holds one /30 per slot the Agent may run.
    pub fn parse(text: &str, slots: usize) -> Result<Self, ExecutorError> {
        let refuse =
            |reason: String| ExecutorError::InvalidRequest(format!("VM subnet {text}: {reason}"));
        let (address, prefix) = text
            .split_once('/')
            .ok_or_else(|| refuse("it is not in a.b.c.d/len form".to_string()))?;
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| refuse("its address is not an IPv4 address".to_string()))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| refuse("its prefix is not a number".to_string()))?;
        if !(MIN_SUBNET_PREFIX..=MAX_SUBNET_PREFIX).contains(&prefix) {
            return Err(refuse(format!(
                "its prefix /{prefix} is outside /{MIN_SUBNET_PREFIX} to /{MAX_SUBNET_PREFIX}"
            )));
        }
        let network = Ipv4Addr::from(u32::from(address) & mask(prefix));
        if network != address {
            return Err(refuse("its address is not the network address".to_string()));
        }
        let subnet = Self { network, prefix };
        let capacity = subnet.slot_capacity();
        if capacity < slots as u64 {
            return Err(refuse(format!(
                "it holds {capacity} VM slots, fewer than the {slots} the Agent may run"
            )));
        }
        Ok(subnet)
    }

    /// The number of /30s the subnet holds.
    pub fn slot_capacity(&self) -> u64 {
        1u64 << (30 - u32::from(self.prefix))
    }

    /// The /30 of `slot`, with the gateway and the guest address.
    pub fn addresses_for(&self, slot: u32) -> Result<VmAddresses, ExecutorError> {
        if u64::from(slot) >= self.slot_capacity() {
            return Err(ExecutorError::InvalidRequest(format!(
                "VM slot {slot} is outside the {} slots of the VM subnet",
                self.slot_capacity()
            )));
        }
        let base = u32::from(self.network) + slot * 4;
        Ok(VmAddresses {
            gateway: Ipv4Addr::from(base + 1),
            guest: Ipv4Addr::from(base + 2),
            prefix: 30,
        })
    }

    /// VH12: true for one of the Agent's own VM taps (the name a VM key gives) whose network lies
    /// inside this subnet, which is the only place such a tap can be.
    fn holds_own_tap(&self, name: &str, network: Ipv4Addr, prefix: u8) -> bool {
        super::cloud_hypervisor::is_vm_key(name)
            && prefix >= self.prefix
            && (u32::from(network) & mask(self.prefix)) == u32::from(self.network)
    }

    /// Refuses a subnet that overlaps a network the host already has (its interfaces,
    /// its containers' bridges included).
    pub fn check_no_overlap(&self, host_networks: &[(Ipv4Addr, u8)]) -> Result<(), ExecutorError> {
        for (address, prefix) in host_networks {
            if overlaps(self.network, self.prefix, *address, *prefix) {
                return Err(ExecutorError::InvalidRequest(format!(
                    "VM subnet {}/{} overlaps the host network {address}/{prefix}",
                    self.network, self.prefix
                )));
            }
        }
        Ok(())
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

/// Whether two IPv4 networks share an address.
pub fn overlaps(a: Ipv4Addr, a_prefix: u8, b: Ipv4Addr, b_prefix: u8) -> bool {
    let shorter = a_prefix.min(b_prefix);
    (u32::from(a) & mask(shorter)) == (u32::from(b) & mask(shorter))
}

/// The file that records a VM's slot, in the sockets root (not in the VM's own folder, which
/// the VMM can write). It is the record of which
/// slot a VM holds across an Agent restart, so a restarted Agent never hands a slot in
/// use to a second VM.
pub fn slot_file(root: &Path, name: &str) -> std::path::PathBuf {
    root.join(format!("{name}.slot"))
}

/// The lowest slot below `capacity` that no `*.slot` file in `folder` holds. A slot file
/// left by a crashed create also holds its slot: that is the safe side to err on.
pub fn lowest_free_slot(folder: &Path, capacity: u64) -> Result<u32, ExecutorError> {
    let mut taken = std::collections::BTreeSet::new();
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(0);
        }
        Err(error) => {
            return Err(ExecutorError::Engine(format!(
                "reading the VM slots in {}: {error}",
                folder.display()
            )))
        }
    };
    for entry in entries {
        let path = entry
            .map_err(|error| ExecutorError::Engine(format!("reading a VM slot: {error}")))?
            .path();
        if path.extension().and_then(|e| e.to_str()) != Some("slot") {
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|error| {
            ExecutorError::Engine(format!("reading {}: {error}", path.display()))
        })?;
        let slot: u32 = text.trim().parse().map_err(|_| {
            ExecutorError::Engine(format!("{} does not hold a VM slot", path.display()))
        })?;
        taken.insert(slot);
    }
    (0..capacity.min(u64::from(u32::MAX)) as u32)
        .find(|slot| !taken.contains(slot))
        .ok_or_else(|| {
            ExecutorError::InvalidRequest(format!("every one of the {capacity} VM slots is in use"))
        })
}

/// The IPv4 networks of this host's interfaces, read with getifaddrs.
pub fn host_ipv4_networks() -> Result<Vec<(Ipv4Addr, u8)>, ExecutorError> {
    Ok(host_ipv4_entries()?
        .into_iter()
        .map(|(_, network, prefix)| (network, prefix))
        .collect())
}

/// VH12: the host's networks, except the Agent's own VM taps inside `subnet`. A tap outlives the
/// Agent that made it, so a restarted Agent finds its own taps in the subnet they were cut from.
pub fn host_ipv4_networks_outside_own_taps(
    subnet: &VmSubnet,
) -> Result<Vec<(Ipv4Addr, u8)>, ExecutorError> {
    Ok(host_ipv4_entries()?
        .into_iter()
        .filter(|(name, network, prefix)| !subnet.holds_own_tap(name, *network, *prefix))
        .map(|(_, network, prefix)| (network, prefix))
        .collect())
}

/// Every IPv4 network on the host, with the name of the interface it is on.
fn host_ipv4_entries() -> Result<Vec<(String, Ipv4Addr, u8)>, ExecutorError> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list we free below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(ExecutorError::Engine(format!(
            "listing the host's interfaces: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut networks = Vec::new();
    let mut entry = head;
    while !entry.is_null() {
        // SAFETY: each entry stays valid until freeifaddrs; the fields read here are plain data.
        let ifa = unsafe { &*entry };
        if !ifa.ifa_addr.is_null() && !ifa.ifa_netmask.is_null() {
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                let address = unsafe {
                    (*(ifa.ifa_addr as *const libc::sockaddr_in))
                        .sin_addr
                        .s_addr
                };
                let netmask = unsafe {
                    (*(ifa.ifa_netmask as *const libc::sockaddr_in))
                        .sin_addr
                        .s_addr
                };
                let address = Ipv4Addr::from(u32::from_be(address));
                let prefix = u32::from_be(netmask).count_ones() as u8;
                let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .to_string();
                networks.push((
                    name,
                    Ipv4Addr::from(u32::from(address) & mask(prefix)),
                    prefix,
                ));
            }
        }
        entry = ifa.ifa_next;
    }
    // SAFETY: `head` came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_slot_gets_its_own_slash_30_with_a_gateway_and_a_guest() {
        let subnet = VmSubnet::parse("10.200.0.0/24", 64).expect("subnet");
        assert_eq!(subnet.slot_capacity(), 64);
        let first = subnet.addresses_for(0).expect("slot 0");
        assert_eq!(first.gateway, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(first.guest, Ipv4Addr::new(10, 200, 0, 2));
        assert_eq!(first.prefix, 30);
        let second = subnet.addresses_for(1).expect("slot 1");
        assert_eq!(second.gateway, Ipv4Addr::new(10, 200, 0, 5));
        assert_eq!(second.guest, Ipv4Addr::new(10, 200, 0, 6));
        assert!(
            subnet.addresses_for(64).is_err(),
            "slot 64 is outside a /24"
        );
    }

    #[test]
    fn a_subnet_too_small_for_the_slots_is_refused() {
        assert!(
            VmSubnet::parse("10.200.0.0/28", 5).is_err(),
            "a /28 holds four /30s"
        );
        assert!(VmSubnet::parse("10.200.0.0/28", 4).is_ok());
    }

    #[test]
    fn a_subnet_must_be_a_network_address_and_a_sane_prefix() {
        assert!(
            VmSubnet::parse("10.200.0.5/24", 1).is_err(),
            "host bits set"
        );
        assert!(
            VmSubnet::parse("10.200.0.0/8", 1).is_err(),
            "/8 is too large"
        );
        assert!(
            VmSubnet::parse("10.200.0.0/30", 1).is_err(),
            "/30 is too small"
        );
        assert!(VmSubnet::parse("not-a-subnet", 1).is_err());
    }

    #[test]
    fn a_subnet_overlapping_a_host_network_is_refused() {
        let subnet = VmSubnet::parse("172.20.0.0/16", 4).expect("subnet");
        assert!(subnet
            .check_no_overlap(&[(Ipv4Addr::new(172, 20, 5, 0), 24)])
            .is_err());
        assert!(subnet
            .check_no_overlap(&[(Ipv4Addr::new(10, 0, 0, 0), 8)])
            .is_ok());
    }

    /// ADR-079 amendment 1: a restarted Agent finds the slots its VMs still hold (their slot
    /// records survive the restart), so it never hands one of them to a second VM.
    #[test]
    fn a_restarted_agent_skips_the_slots_its_running_vms_still_hold() {
        let directory = tempfile::tempdir().expect("dir");
        std::fs::write(directory.path().join("vm-a.slot"), "0").expect("slot 0");
        std::fs::write(directory.path().join("vm-b.slot"), "1").expect("slot 1");
        assert_eq!(lowest_free_slot(directory.path(), 4).expect("free"), 2);
        // A VM removed frees its slot, and the lowest free slot is taken again.
        std::fs::remove_file(directory.path().join("vm-a.slot")).expect("remove");
        assert_eq!(lowest_free_slot(directory.path(), 4).expect("free"), 0);
        // Every slot in use is refused, never reused.
        std::fs::write(directory.path().join("vm-a.slot"), "0").expect("slot 0");
        std::fs::write(directory.path().join("vm-c.slot"), "2").expect("slot 2");
        std::fs::write(directory.path().join("vm-d.slot"), "3").expect("slot 3");
        assert!(lowest_free_slot(directory.path(), 4).is_err());
    }

    #[test]
    fn the_host_networks_include_the_loopback() {
        let networks = host_ipv4_networks().expect("interfaces");
        assert!(networks
            .iter()
            .any(|(address, prefix)| *address == Ipv4Addr::new(127, 0, 0, 0) && *prefix == 8));
    }
}

#[cfg(test)]
mod own_tap_tests {
    use super::*;

    #[test]
    fn a_restarted_agent_does_not_refuse_its_own_taps_inside_the_subnet() {
        let subnet = VmSubnet::parse("10.200.0.0/24", 4).expect("parses");
        // The Agent's own tap for a slot, inside the subnet.
        assert!(subnet.holds_own_tap("oinfra1a2b3c4d", Ipv4Addr::new(10, 200, 0, 0), 30));
        // Any other interface in the subnet still counts as an overlap.
        assert!(!subnet.holds_own_tap("eth0", Ipv4Addr::new(10, 200, 0, 0), 30));
        assert!(!subnet.holds_own_tap("oinfra1a2b3c4d", Ipv4Addr::new(10, 0, 0, 0), 8));
        assert!(!subnet.holds_own_tap("oinfra1a2b3c4d", Ipv4Addr::new(172, 20, 0, 0), 16));
        // A tap outside the subnet is not ours to skip.
        assert!(!subnet.holds_own_tap("oinfra1a2b3c4d", Ipv4Addr::new(10, 201, 0, 0), 30));
    }
}
