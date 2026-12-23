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
pub const MAX_LIFETIME: u32 = 3600;
pub const MAX_HOST_PORT: usize = 64;
const FUTURE_SKEW: u64 = 60;
const SIGNED_MAX: usize = 217;
const SIG_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub genesis: [u8; 32],
    pub lease_id: u64,
    pub provider: [u8; 32],
    pub port: u16,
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
        b.push(VERSION);
        b.extend_from_slice(&self.genesis);
        b.extend_from_slice(&self.lease_id.to_le_bytes());
        b.extend_from_slice(&self.provider);
        b.extend_from_slice(&self.port.to_le_bytes());
        b.extend_from_slice(&self.key_fingerprint);
        b.extend_from_slice(&self.signed_at.to_le_bytes());
        b.extend_from_slice(&self.lifetime.to_le_bytes());
        b.extend_from_slice(&(self.host_port.len() as u32).to_le_bytes());
        b.extend_from_slice(self.host_port.as_bytes());
        b
    }

    /// The shape rules (LR2 and the lengths): one spelling of a literal address and port.
    pub fn check_shape(&self) -> Result<(), RecordRefused> {
        let hp = &self.host_port;
        if hp.is_empty() || hp.len() > MAX_HOST_PORT {
            return Err(RecordRefused);
        }
        if hp.bytes().any(|c| c <= b' ' || c >= 0x7f) {
            return Err(RecordRefused);
        }
        // A zone, a name, or anything that is not a socket address is refused by the parse.
        let sock: SocketAddr = hp.parse().map_err(|_| RecordRefused)?;
        if sock.port() != self.port || self.port == 0 {
            return Err(RecordRefused);
        }
        let ip = sock.ip();
        if let IpAddr::V6(v6) = ip {
            if v6.to_ipv4_mapped().is_some() {
                return Err(RecordRefused);
            }
        }
        // The text must be the one the parsed address prints.
        if sock.to_string() != *hp {
            return Err(RecordRefused);
        }
        if self.lifetime == 0 || self.lifetime > MAX_LIFETIME {
            return Err(RecordRefused);
        }
        Ok(())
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

/// LR3: the address rule of ADR-013 Amendment 1, applied when a record is taken and
/// again at dial. Loopback is allowed only for development.
pub fn check_lease_address(r: &LeaseRecord, allow_loopback: bool) -> Result<(), RecordRefused> {
    let sock: SocketAddr = r.host_port.parse().map_err(|_| RecordRefused)?;
    let ip = sock.ip();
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

fn refused_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_unspecified()
        || a.is_multicast()
        || a.is_link_local()
        || a.is_private()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 shared (CGNAT)
        || o[0] == 0
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmark
        || a.is_broadcast()
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] >= 240)
}

fn refused_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xffc0) == 0xfe80 // link-local
        || (s[0] & 0xfe00) == 0xfc00 // unique local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || !(s[0] & 0xe000 == 0x2000) // outside global unicast 2000::/3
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
    if take(1)?[0] != VERSION {
        return Err(RecordRefused);
    }
    let mut genesis = [0u8; 32];
    genesis.copy_from_slice(take(32)?);
    let lease_id = u64::from_le_bytes(take(8)?.try_into().map_err(|_| RecordRefused)?);
    let mut provider = [0u8; 32];
    provider.copy_from_slice(take(32)?);
    let port = u16::from_le_bytes(take(2)?.try_into().map_err(|_| RecordRefused)?);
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
