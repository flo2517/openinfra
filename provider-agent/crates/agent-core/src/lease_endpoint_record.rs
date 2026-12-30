//! The signed lease endpoint record (ADR-069 Amendment 3), Rust reader.
//!
//! It checks the same bytes, with the same rules, as the Go reader in
//! `control-plane/internal/gateway/leaserecord.go`, and it reads the same committed
//! vector (`control-plane/internal/gateway/testdata/lease-endpoint-record-v1.json`).
//! The byte layout, the one-spelling rule (LR2) and the lease argument (LR1) are shared.
//! The address rule (LR3) is a separate check, applied when a record is taken and
//! again at dial.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const DOMAIN: &[u8] = b"openinfra/ingress-endpoint/v1\0";
pub const VERSION: u8 = 1;
/// Version 2 adds the container port (C) after the port: the route opens only when C is the
/// declared port (ADR-069 Amendment 5, section 3).
pub const VERSION_2: u8 = 2;
pub const MAX_LIFETIME: u32 = 3600;
pub const MAX_HOST_PORT: usize = 64;
const FUTURE_SKEW: u64 = 60;
const SIGNED_MAX: usize = 219;
const SIG_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub genesis: [u8; 32],
    pub lease_id: u64,
    pub provider: [u8; 32],
    pub port: u16,
    /// The container port (C). Zero means a version 1 record.
    pub container_port: u16,
    pub key_fingerprint: [u8; 32],
    pub signed_at: u64,
    pub lifetime: u32,
    pub host_port: String,
}

/// One error for every refusal; the reason is for logs only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordRefused;

impl LeaseRecord {
    /// The signed bytes, in the order of the Amendment.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(SIGNED_MAX);
        b.extend_from_slice(DOMAIN);
        b.push(if self.container_port != 0 {
            VERSION_2
        } else {
            VERSION
        });
        b.extend_from_slice(&self.genesis);
        b.extend_from_slice(&self.lease_id.to_le_bytes());
        b.extend_from_slice(&self.provider);
        b.extend_from_slice(&self.port.to_le_bytes());
        if self.container_port != 0 {
            b.extend_from_slice(&self.container_port.to_le_bytes());
        }
        b.extend_from_slice(&self.key_fingerprint);
        b.extend_from_slice(&self.signed_at.to_le_bytes());
        b.extend_from_slice(&self.lifetime.to_le_bytes());
        b.extend_from_slice(&(self.host_port.len() as u32).to_le_bytes());
        b.extend_from_slice(self.host_port.as_bytes());
        b
    }

    /// The shape rules (LR2 and the lengths): one spelling of a literal address and port.
    pub fn check_shape(&self) -> Result<(), RecordRefused> {
        match self.shape_fault() {
            None => Ok(()),
            Some(_) => Err(RecordRefused),
        }
    }

    /// Which shape rule the record breaks, for a log line: the rule, never the record's content.
    pub fn shape_fault(&self) -> Option<&'static str> {
        let hp = &self.host_port;
        if hp.is_empty() || hp.len() > MAX_HOST_PORT {
            return Some("the endpoint is empty or too long");
        }
        if hp.bytes().any(|c| c <= b' ' || c >= 0x7f) {
            return Some("the endpoint holds a space or a byte that is not ASCII");
        }
        // A zone, a name, or anything that is not a socket address is refused by the parse.
        // LR5: a numeric zone parses here but is not one spelling: refuse any '%' and any scope id.
        if hp.contains('%') {
            return Some("the endpoint names a zone");
        }
        let Ok(sock) = hp.parse::<SocketAddr>() else {
            return Some("the endpoint is not a literal address:port (a host name is not one)");
        };
        if let SocketAddr::V6(v6) = sock {
            if v6.scope_id() != 0 {
                return Some("the endpoint names a zone");
            }
        }
        if sock.port() != self.port || self.port == 0 {
            return Some("the port is zero or not the endpoint's");
        }
        if let IpAddr::V6(v6) = sock.ip() {
            if v6.to_ipv4_mapped().is_some() {
                return Some("the endpoint is an IPv4-mapped IPv6 address");
            }
        }
        // The text must be the one the parsed address prints.
        if sock.to_string() != *hp {
            return Some("the endpoint is not spelled as its address prints");
        }
        if self.lifetime == 0 || self.lifetime > MAX_LIFETIME {
            return Some("the lifetime is zero or too long");
        }
        None
    }
}

/// Verifies `wire` for `lease`, against the genesis, the provider and the provider's
/// present key, at `now` (unix seconds). Address rules are not applied here (LR3).
pub fn verify(
    wire: &[u8],
    genesis: &[u8; 32],
    provider: &[u8; 32],
    lease: u64,
    present_key: &VerifyingKey,
    now: u64,
) -> Result<LeaseRecord, RecordRefused> {
    if wire.len() <= SIG_LEN || wire.len() > SIGNED_MAX + SIG_LEN {
        return Err(RecordRefused);
    }
    let (signed, sig) = wire.split_at(wire.len() - SIG_LEN);
    let sig: [u8; SIG_LEN] = sig.try_into().map_err(|_| RecordRefused)?;
    present_key
        .verify(signed, &Signature::from_bytes(&sig))
        .map_err(|_| RecordRefused)?;
    let r = parse_signed(signed)?;
    if r.genesis != *genesis || r.provider != *provider || r.lease_id != lease {
        return Err(RecordRefused);
    }
    r.check_shape()?;
    if r.signed_at > now + FUTURE_SKEW {
        return Err(RecordRefused);
    }
    if now >= r.signed_at + u64::from(r.lifetime) {
        return Err(RecordRefused);
    }
    Ok(r)
}

/// LR3: the address rule, the same list as the Go gateway's target check
/// (control-plane/internal/gateway/endpoints.go, checkTarget). An IPv4-mapped address is
/// judged by its IPv4 form. Loopback is allowed only for development.
pub fn check_lease_address(r: &LeaseRecord, allow_loopback: bool) -> Result<(), RecordRefused> {
    let sock: SocketAddr = r.host_port.parse().map_err(|_| RecordRefused)?;
    let ip = match sock.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    if ip.is_loopback() {
        return if allow_loopback {
            Ok(())
        } else {
            Err(RecordRefused)
        };
    }
    let refused = match ip {
        IpAddr::V4(v4) => refused_v4(v4),
        IpAddr::V6(v6) => refused_v6(v6),
    };
    if refused {
        Err(RecordRefused)
    } else {
        Ok(())
    }
}

/// Whether a `host:port` can be reached from the Internet: a public unicast
/// address, or a DNS name that is not a local one. A name is not looked up.
pub fn is_public(host_port: &str) -> bool {
    if let Ok(sock) = host_port.parse::<SocketAddr>() {
        return match sock.ip() {
            IpAddr::V4(v4) => !v4.is_loopback() && !refused_v4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(_) => false,
                None => !v6.is_loopback() && !refused_v6(v6),
            },
        };
    }
    let Some((host, _)) = host_port.rsplit_once(':') else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    // A single label is a name of the local network alone.
    host.contains('.')
        && ![".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
}

fn in_v4(a: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (u32::from(a) & mask) == (u32::from_be_bytes(net) & mask)
}

fn in_v6(a: Ipv6Addr, net: [u16; 8], bits: u32) -> bool {
    let mut mask = [0u16; 8];
    for (i, m) in mask.iter_mut().enumerate() {
        let lo = (i as u32) * 16;
        *m = if bits >= lo + 16 {
            u16::MAX
        } else if bits <= lo {
            0
        } else {
            u16::MAX << (16 - (bits - lo))
        };
    }
    let s = a.segments();
    (0..8).all(|i| (s[i] & mask[i]) == (net[i] & mask[i]))
}

fn refused_v4(a: Ipv4Addr) -> bool {
    a.is_unspecified()
        || a.is_multicast()
        || a.is_link_local()
        || a.is_private()
        || in_v4(a, [100, 64, 0, 0], 10) // shared address space (RFC 6598)
        || in_v4(a, [0, 0, 0, 0], 8)
        || in_v4(a, [192, 0, 0, 0], 24)
        || in_v4(a, [192, 0, 2, 0], 24) // TEST-NET-1
        || in_v4(a, [192, 88, 99, 0], 24)
        || in_v4(a, [198, 18, 0, 0], 15) // benchmarking
        || in_v4(a, [198, 51, 100, 0], 24) // TEST-NET-2
        || in_v4(a, [203, 0, 113, 0], 24) // TEST-NET-3
        || in_v4(a, [240, 0, 0, 0], 4)
}

fn refused_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xffc0) == 0xfe80 // link-local unicast
        || (s[0] & 0xfe00) == 0xfc00 // unique local (private)
        || !in_v6(a, [0x2000, 0, 0, 0, 0, 0, 0, 0], 3) // global unicast 2000::/3 only
        || in_v6(a, [0, 0, 0, 0, 0, 0, 0, 0], 128)
        || in_v6(a, [0, 0, 0, 0, 0, 0, 0, 0], 96) // IPv4-compatible (deprecated)
        || in_v6(a, [0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96) // NAT64 well-known
        || in_v6(a, [0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48)
        || in_v6(a, [0x100, 0, 0, 0, 0, 0, 0, 0], 64) // discard-only
        || in_v6(a, [0x2001, 0, 0, 0, 0, 0, 0, 0], 32) // Teredo
        || in_v6(a, [0x2001, 2, 0, 0, 0, 0, 0, 0], 48) // benchmarking
        || in_v6(a, [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32) // documentation
        || in_v6(a, [0x2002, 0, 0, 0, 0, 0, 0, 0], 16) // 6to4
        || in_v6(a, [0x3fff, 0, 0, 0, 0, 0, 0, 0], 20) // documentation
}

fn parse_signed(b: &[u8]) -> Result<LeaseRecord, RecordRefused> {
    let mut rest = b;
    let mut take = |n: usize| -> Result<&[u8], RecordRefused> {
        if rest.len() < n {
            return Err(RecordRefused);
        }
        let (head, tail) = rest.split_at(n);
        rest = tail;
        Ok(head)
    };
    if take(DOMAIN.len())? != DOMAIN {
        return Err(RecordRefused);
    }
    let version = take(1)?[0];
    let mut genesis = [0u8; 32];
    genesis.copy_from_slice(take(32)?);
    let lease_id = u64::from_le_bytes(take(8)?.try_into().map_err(|_| RecordRefused)?);
    let mut provider = [0u8; 32];
    provider.copy_from_slice(take(32)?);
    let port = u16::from_le_bytes(take(2)?.try_into().map_err(|_| RecordRefused)?);
    let container_port = match version {
        VERSION => 0,
        VERSION_2 => {
            let c = u16::from_le_bytes(take(2)?.try_into().map_err(|_| RecordRefused)?);
            if c == 0 {
                return Err(RecordRefused);
            }
            c
        }
        _ => return Err(RecordRefused),
    };
    let mut key_fingerprint = [0u8; 32];
    key_fingerprint.copy_from_slice(take(32)?);
    let signed_at = u64::from_le_bytes(take(8)?.try_into().map_err(|_| RecordRefused)?);
    let lifetime = u32::from_le_bytes(take(4)?.try_into().map_err(|_| RecordRefused)?);
    let n = u32::from_le_bytes(take(4)?.try_into().map_err(|_| RecordRefused)?) as usize;
    if n == 0 || n > MAX_HOST_PORT {
        return Err(RecordRefused);
    }
    let host_port = String::from_utf8(take(n)?.to_vec()).map_err(|_| RecordRefused)?;
    if !rest.is_empty() {
        return Err(RecordRefused);
    }
    Ok(LeaseRecord {
        genesis,
        lease_id,
        provider,
        port,
        container_port,
        key_fingerprint,
        signed_at,
        lifetime,
        host_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    const VECTOR: &str = include_str!(
        "../../../../control-plane/internal/gateway/testdata/lease-endpoint-record-v1.json"
    );

    struct Vector {
        key: VerifyingKey,
        genesis: [u8; 32],
        provider: [u8; 32],
        lease: u64,
        read_at: u64,
        wire: Vec<u8>,
        refusals: Vec<(String, Vec<u8>)>,
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex in the vector")
    }

    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().expect("32 bytes in the vector")
    }

    fn vector() -> Vector {
        let v: serde_json::Value = serde_json::from_str(VECTOR).expect("vector parses");
        let seed = arr32(v["seed_hex"].as_str().unwrap());
        let key = SigningKey::from_bytes(&seed).verifying_key();
        let refusals = v["refusals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().to_string(),
                    unhex(r["wire_hex"].as_str().unwrap()),
                )
            })
            .collect();
        Vector {
            key,
            genesis: arr32(v["genesis_hex"].as_str().unwrap()),
            provider: arr32(v["provider_hex"].as_str().unwrap()),
            lease: v["lease_id"].as_u64().unwrap(),
            read_at: v["read_at"].as_u64().unwrap(),
            wire: unhex(v["wire_hex"].as_str().unwrap()),
            refusals,
        }
    }

    #[test]
    fn the_committed_vector_verifies_at_its_read_time() {
        let v = vector();
        let r = verify(&v.wire, &v.genesis, &v.provider, v.lease, &v.key, v.read_at)
            .expect("vector verifies");
        assert_eq!(r.host_port, "203.0.113.7:8443");
        assert_eq!(r.signed_bytes().len() + SIG_LEN, v.wire.len());
    }

    #[test]
    fn every_refusal_in_the_vector_is_refused() {
        let v = vector();
        assert!(!v.refusals.is_empty());
        for (name, wire) in &v.refusals {
            assert!(
                verify(wire, &v.genesis, &v.provider, v.lease, &v.key, v.read_at).is_err(),
                "{name}: accepted"
            );
        }
    }

    #[test]
    fn another_lease_is_refused() {
        let v = vector();
        assert!(verify(
            &v.wire,
            &v.genesis,
            &v.provider,
            v.lease + 1,
            &v.key,
            v.read_at
        )
        .is_err());
    }

    #[test]
    fn an_expired_or_future_record_is_refused() {
        let v = vector();
        let r = verify(&v.wire, &v.genesis, &v.provider, v.lease, &v.key, v.read_at).unwrap();
        assert!(verify(
            &v.wire,
            &v.genesis,
            &v.provider,
            v.lease,
            &v.key,
            r.signed_at + r.lifetime as u64
        )
        .is_err());
        assert!(verify(
            &v.wire,
            &v.genesis,
            &v.provider,
            v.lease,
            &v.key,
            r.signed_at - 61
        )
        .is_err());
        assert!(verify(
            &v.wire,
            &v.genesis,
            &v.provider,
            v.lease,
            &v.key,
            r.signed_at - 60
        )
        .is_ok());
    }

    #[test]
    fn the_address_rule_refuses_loopback_metadata_and_unspecified() {
        let v = vector();
        let mut r = verify(&v.wire, &v.genesis, &v.provider, v.lease, &v.key, v.read_at).unwrap();
        // The vector's documentation address is refused by the production rule.
        assert!(check_lease_address(&r, false).is_err());
        for hp in [
            "127.0.0.1:8443",
            "0.0.0.0:8443",
            "169.254.169.254:8443",
            "10.0.0.5:8443",
            "100.64.0.9:8443",
        ] {
            r.host_port = hp.to_string();
            assert!(check_lease_address(&r, false).is_err(), "{hp}: passed");
        }
        r.host_port = "127.0.0.1:8443".to_string();
        assert!(check_lease_address(&r, true).is_ok());
    }
}

#[cfg(test)]
mod address_fixture_tests {
    use super::*;

    /// The same fixture the Go gateway reads (LR3): both must refuse the same addresses.
    #[test]
    fn the_address_rule_matches_the_shared_fixture() {
        let raw = include_str!(
            "../../../../control-plane/internal/gateway/testdata/lease-address-rule-v1.json"
        );
        let rows: serde_json::Value = serde_json::from_str(raw).expect("fixture parses");
        for row in rows.as_array().expect("an array") {
            let addr = row["addr"].as_str().unwrap();
            let want = row["refused"].as_bool().unwrap();
            let host_port = match addr.parse::<IpAddr>().unwrap() {
                IpAddr::V4(_) => format!("{addr}:8443"),
                IpAddr::V6(_) => format!("[{addr}]:8443"),
            };
            let r = LeaseRecord {
                genesis: [0; 32],
                lease_id: 1,
                provider: [0; 32],
                port: 8443,
                container_port: 0,
                key_fingerprint: [0; 32],
                signed_at: 0,
                lifetime: 60,
                host_port,
            };
            let refused = check_lease_address(&r, false).is_err();
            assert_eq!(
                refused, want,
                "{addr}: refused = {refused}, fixture says {want}"
            );
        }
    }
}

#[cfg(test)]
mod is_public_tests {
    use super::is_public;

    #[test]
    fn only_addresses_a_tenant_would_dial_are_public() {
        for public in [
            "8.8.8.8:50060",
            "[2606:4700::1111]:1",
            "node.example.org:50060",
        ] {
            assert!(is_public(public), "{public}");
        }
        for private in [
            "127.0.0.1:50060",
            "10.0.0.1:1",
            "192.168.1.2:1",
            "169.254.0.1:1",
            "100.64.0.1:1",
            "0.0.0.0:1",
            "[::1]:1",
            "[fe80::1]:1",
            "[fd00::1]:1",
            "[::ffff:8.8.8.8]:1",
            "localhost:1",
            "storage:1",
            "node.local:1",
            "node.home.arpa.:1",
            "nothing",
        ] {
            assert!(!is_public(private), "{private}");
        }
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn arr32(v: &serde_json::Value, key: &str) -> [u8; 32] {
        hex::decode(v[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// The gateway's version 2 vector (testdata/lease-endpoint-record-v2.json): the record verifies,
    /// and each listed refusal is refused.
    #[test]
    fn the_v2_vector_verifies_and_its_refusals_are_refused() {
        let v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../testdata/lease-endpoint-record-v2.json"))
                .unwrap();
        let key = SigningKey::from_bytes(&arr32(&v, "seed_hex"));
        let public = key.verifying_key();
        let genesis = arr32(&v, "genesis_hex");
        let provider = arr32(&v, "provider_hex");
        let lease = v["lease_id"].as_u64().unwrap();
        let now = v["read_at"].as_u64().unwrap();
        let wire = hex::decode(v["wire_hex"].as_str().unwrap()).unwrap();
        let r = verify(&wire, &genesis, &provider, lease, &public, now).unwrap();
        assert_eq!(r.container_port, 8080);
        assert_eq!(r.port, 20443);
        assert_eq!(r.host_port, "203.0.113.7:20443");
        for case in v["refusals"].as_array().unwrap() {
            let bad = hex::decode(case["wire_hex"].as_str().unwrap()).unwrap();
            assert!(
                verify(&bad, &genesis, &provider, lease, &public, now).is_err(),
                "refusal '{}' was read",
                case["name"]
            );
        }
    }
}
