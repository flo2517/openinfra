//! Names and addresses both sides derive instead of exchanging (ADR-065 §5).

use std::net::Ipv4Addr;
use std::ops::RangeInclusive;

/// `MaxNetworkMembers` in the runtime.
pub const MAX_MEMBERS: u8 = 16;
pub const PREFIX_LEN: u8 = 27;

/// `10.254.0.(slot + 1)`, or `None` for a slot no network can have.
pub fn overlay_address(slot: u8) -> Option<Ipv4Addr> {
    (slot < MAX_MEMBERS).then(|| Ipv4Addr::new(10, 254, 0, slot + 1))
}

/// The lease's interface name: `om` + the lease id in base 36, which is at
/// most 15 characters, the Linux limit.
pub fn interface_name(lease_id: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut rest = lease_id;
    let mut digits = Vec::new();
    loop {
        digits.push(DIGITS[(rest % 36) as usize] as char);
        rest /= 36;
        if rest == 0 {
            break;
        }
    }
    let number: String = digits.iter().rev().collect();
    format!("om{number}")
}

/// `FIRST-LAST`, above the privileged ports.
pub fn port_range(text: &str) -> Result<RangeInclusive<u16>, String> {
    let parse = |port: &str| port.parse::<u16>().map_err(|_| "not a port".to_string());
    let (first, last) = text.split_once('-').ok_or("expected FIRST-LAST")?;
    let range = parse(first)?..=parse(last)?;
    if range.is_empty() || *range.start() < 1024 {
        return Err("empty range, or a port below 1024".into());
    }
    Ok(range)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_cover_the_slots_and_nothing_else() {
        assert_eq!(overlay_address(0), Some(Ipv4Addr::new(10, 254, 0, 1)));
        assert_eq!(overlay_address(15), Some(Ipv4Addr::new(10, 254, 0, 16)));
        assert_eq!(overlay_address(16), None);
    }

    #[test]
    fn interface_names_are_distinct_and_fit_ifnamsiz() {
        assert_eq!(interface_name(0), "om0");
        assert_eq!(interface_name(36), "om10");
        assert!(interface_name(u64::MAX).len() <= 15);
        assert_ne!(interface_name(1 << 32), interface_name((1 << 32) + 1));
    }

    #[test]
    fn a_port_range_stays_above_the_privileged_ports() {
        assert_eq!(port_range("51820-51999"), Ok(51820..=51999));
        for text in ["53-60", "2000-1999", "51820", "a-b", "1024-70000"] {
            assert!(port_range(text).is_err(), "{text}");
        }
    }
}
