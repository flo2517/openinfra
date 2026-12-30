//! Endpoint-ownership proof, ADR-069 Amendment 1 (GW1b): the responder side.
//!
//! The gateway chooses the challenge and calls the endpoint. The Agent answers
//! with a composite signature (ADR-050) over the canonical message below. The
//! byte layout and the context tag match the Go reference in
//! `control-plane/internal/gateway/ownership.go`, and both sides are checked
//! against each other by the committed vectors in `testdata/`.
//!
//! Off by default: nothing here opens a listener or signs on its own. The
//! Agent signs only when a challenge names its own configured address and one
//! of its own leases.

use crate::composite::{self, CompositeKeyPair};

/// The composite-signature domain tag. A signature for any other purpose does
/// not verify here.
pub const PROOF_CONTEXT: &str = "openinfra/gateway-endpoint-proof/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProofError {
    #[error("challenge names {challenged:?}, this Agent serves {own:?}")]
    ForeignAddress { challenged: String, own: String },
    #[error("lease {0} is not this Agent's")]
    ForeignLease(u64),
    #[error("the challenge names another chain's genesis")]
    ForeignGenesis,
    #[error("the challenge names another account")]
    ForeignAccount,
    #[error("endpoint ownership proof refused")]
    Refused,
    #[error("the address is longer than 65535 bytes")]
    AddressTooLong,
}

/// What the gateway sends and what the answer must commit to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: [u8; 32],
    pub genesis: [u8; 32],
    pub account: [u8; 32],
    pub lease: u64,
    pub finalized_block: u64,
    pub finalized_block_hash: [u8; 32],
    /// The exact host:port the gateway will call.
    pub address: String,
}

impl Challenge {
    /// The canonical bytes the Agent signs: fixed-width fields in order, the
    /// two integers big-endian, and the address length-prefixed.
    pub fn message(&self) -> Result<Vec<u8>, ProofError> {
        let addr = self.address.as_bytes();
        let len = u16::try_from(addr.len()).map_err(|_| ProofError::AddressTooLong)?;
        let mut m = Vec::with_capacity(32 * 3 + 8 + 8 + 32 + 2 + addr.len());
        m.extend_from_slice(&self.nonce);
        m.extend_from_slice(&self.genesis);
        m.extend_from_slice(&self.account);
        m.extend_from_slice(&self.lease.to_be_bytes());
        m.extend_from_slice(&self.finalized_block.to_be_bytes());
        m.extend_from_slice(&self.finalized_block_hash);
        m.extend_from_slice(&len.to_be_bytes());
        m.extend_from_slice(addr);
        Ok(m)
    }
}

impl Challenge {
    /// Reads the canonical message back into a challenge: the exact inverse of `message`.
    /// `None` for any length that does not match the address length it declares.
    pub fn from_message(msg: &[u8]) -> Option<Self> {
        const FIXED: usize = 32 * 3 + 8 + 8 + 32 + 2;
        if msg.len() < FIXED {
            return None;
        }
        let arr = |at: usize| -> [u8; 32] { msg[at..at + 32].try_into().expect("32 bytes") };
        let u64_at = |at: usize| u64::from_be_bytes(msg[at..at + 8].try_into().expect("8 bytes"));
        let addr_len = u16::from_be_bytes([msg[FIXED - 2], msg[FIXED - 1]]) as usize;
        if msg.len() != FIXED + addr_len {
            return None;
        }
        let address = std::str::from_utf8(&msg[FIXED..]).ok()?.to_string();
        Some(Self {
            nonce: arr(0),
            genesis: arr(32),
            account: arr(64),
            lease: u64_at(96),
            finalized_block: u64_at(104),
            finalized_block_hash: arr(112),
            address,
        })
    }
}

/// The responder's side. Signs only for its own address, its own leases, and
/// its own chain genesis and account (GP2): lease ids are per chain, so a key
/// must not vouch for another chain's lease of the same number.
pub fn answer(
    key: &CompositeKeyPair,
    published: &std::collections::HashMap<u64, String>,
    own_genesis: &[u8; 32],
    own_account: &[u8; 32],
    challenge: &Challenge,
) -> Result<Vec<u8>, ProofError> {
    if &challenge.genesis != own_genesis {
        return Err(ProofError::ForeignGenesis);
    }
    if &challenge.account != own_account {
        return Err(ProofError::ForeignAccount);
    }
    // GR1: the Agent answers only for the host and port it published for this
    // lease. A port of another lease, or of the Agent's own services, is not
    // one it published for this lease, so it is refused.
    let own = match published.get(&challenge.lease) {
        Some(own) => own,
        None => return Err(ProofError::ForeignLease(challenge.lease)),
    };
    if challenge.address != *own {
        return Err(ProofError::ForeignAddress {
            challenged: challenge.address.clone(),
            own: own.clone(),
        });
    }
    let msg = challenge.message()?;
    key.sign(PROOF_CONTEXT, &msg)
        .map_err(|_| ProofError::Refused)
}

/// Bounds the challenges this Agent answers per window, per source (IPv6 keyed
/// by /64) and in total (GP3). A challenge from an arbitrary party must not
/// make the Agent sign at will. A refused challenge counts against its source.
pub struct ChallengeLimiter {
    per_source: u32,
    total: u32,
    window: std::time::Duration,
    counts: std::collections::HashMap<String, (std::time::Instant, u32)>,
    total_start: Option<std::time::Instant>,
    total_count: u32,
}

impl ChallengeLimiter {
    pub fn new(per_source: u32, total: u32, window: std::time::Duration) -> Self {
        Self {
            per_source,
            total,
            window,
            counts: Default::default(),
            total_start: None,
            total_count: 0,
        }
    }

    /// Records one challenge from `source` ("ip" or "ip:port") and reports
    /// whether it may be answered.
    pub fn allow(&mut self, source: &str, now: std::time::Instant) -> bool {
        match self.total_start {
            Some(t) if now.duration_since(t) < self.window => {}
            _ => {
                self.total_start = Some(now);
                self.total_count = 0;
            }
        }
        if self.counts.len() > 10_000 {
            self.counts.clear();
        }
        let key = source_key(source);
        let entry = self.counts.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        if entry.1 > self.per_source || self.total_count >= self.total {
            return false;
        }
        self.total_count += 1;
        true
    }
}

/// An IPv4 source is keyed by its address without the port. An IPv6 source is
/// keyed by its /64, so one subnet cannot take the per-source allowance many times.
fn source_key(source: &str) -> String {
    let host = match source.rsplit_once(':') {
        Some((h, port))
            if port.chars().all(|c| c.is_ascii_digit())
                && !h.is_empty()
                && !source.starts_with('[') =>
        {
            h
        }
        _ => source
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(source),
    };
    match host.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => {
            let o = ip.octets();
            let mut masked = [0u8; 16];
            masked[..8].copy_from_slice(&o[..8]);
            format!("{}/64", std::net::Ipv6Addr::from(masked))
        }
        Err(_) => host.to_string(),
    }
}

/// The gateway's check, in Rust, for the cross-language vector. The gateway
/// itself is the Go implementation; this exists so the Agent's own tests can
/// prove the encoding round-trips.
pub fn verify(public_key: &[u8], challenge: &Challenge, sig: &[u8]) -> Result<(), ProofError> {
    let msg = challenge.message()?;
    composite::verify(public_key, PROOF_CONTEXT, &msg, sig).map_err(|_| ProofError::Refused)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    /// Test helper: every lease of the set published at one address.
    fn pub_map(leases: &HashSet<u64>, address: &str) -> std::collections::HashMap<u64, String> {
        leases.iter().map(|l| (*l, address.to_string())).collect()
    }

    use super::*;
    use crate::composite::ParamSet;

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[7u8; 64]).unwrap()
    }

    fn fixed_challenge() -> Challenge {
        let mut c = Challenge {
            nonce: [0; 32],
            genesis: [0; 32],
            account: [0; 32],
            lease: 0x0102030405060708,
            finalized_block: 0x1112131415161718,
            finalized_block_hash: [0; 32],
            address: "203.0.113.9:4443".to_string(),
        };
        for i in 0..32 {
            c.nonce[i] = 0x10 + i as u8;
            c.genesis[i] = 0x20 + i as u8;
            c.account[i] = 0x30 + i as u8;
            c.finalized_block_hash[i] = 0x40 + i as u8;
        }
        c
    }

    #[test]
    fn message_layout_matches_the_go_reference() {
        let c = Challenge {
            nonce: [0; 32],
            genesis: [0; 32],
            account: [0; 32],
            lease: 1,
            finalized_block: 2,
            finalized_block_hash: [0; 32],
            address: "8.8.8.8:443".to_string(),
        };
        let m = c.message().unwrap();
        // 96 zero bytes, lease BE, block BE, 32 zero bytes, length BE, address.
        assert_eq!(&m[96..104], &1u64.to_be_bytes());
        assert_eq!(&m[104..112], &2u64.to_be_bytes());
        assert_eq!(&m[144..146], &[0x00, 0x0b]);
        assert_eq!(&m[146..], b"8.8.8.8:443");
        assert_eq!(m.len(), 146 + 11);
    }

    #[test]
    fn an_honest_answer_verifies_and_a_changed_field_does_not() {
        let k = key();
        let c = fixed_challenge();
        let leases: HashSet<u64> = [c.lease].into_iter().collect();
        let sig = answer(
            &k,
            &pub_map(&leases, &c.address),
            &c.genesis,
            &c.account,
            &c,
        )
        .unwrap();
        verify(&k.public_key(), &c, &sig).unwrap();
        let mut other = c.clone();
        other.nonce[0] ^= 1;
        assert_eq!(
            verify(&k.public_key(), &other, &sig),
            Err(ProofError::Refused)
        );
    }

    #[test]
    fn the_responder_refuses_a_foreign_address_or_lease() {
        let k = key();
        let c = fixed_challenge();
        let leases: HashSet<u64> = [c.lease].into_iter().collect();
        assert!(matches!(
            answer(
                &k,
                &pub_map(&leases, "1.1.1.1:443"),
                &c.genesis,
                &c.account,
                &c
            ),
            Err(ProofError::ForeignAddress { .. })
        ));
        let other: HashSet<u64> = [99].into_iter().collect();
        assert_eq!(
            answer(&k, &pub_map(&other, &c.address), &c.genesis, &c.account, &c),
            Err(ProofError::ForeignLease(c.lease))
        );
    }

    /// Verifies the Go gateway's vector (`testdata/endpoint-proof-go.json`).
    #[test]
    fn verifies_the_go_vector() {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/endpoint-proof-go.json"
        ))
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let c = vector_challenge(&v);
        let msg = c.message().unwrap();
        assert_eq!(
            hex::encode(&msg),
            v["message_hex"].as_str().unwrap(),
            "message bytes differ from Go"
        );
        let pk = hex::decode(v["public_key_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(v["signature_hex"].as_str().unwrap()).unwrap();
        verify(&pk, &c, &sig).expect("the Go signature must verify in Rust");
    }

    fn vector_challenge(v: &serde_json::Value) -> Challenge {
        let h32 = |k: &str| -> [u8; 32] {
            let b = hex::decode(v[k].as_str().unwrap()).unwrap();
            b.try_into().unwrap()
        };
        Challenge {
            nonce: h32("nonce_hex"),
            genesis: h32("genesis_hex"),
            account: h32("account_hex"),
            lease: v["lease"].as_u64().unwrap(),
            finalized_block: v["finalized_block"].as_u64().unwrap(),
            finalized_block_hash: h32("finalized_block_hash_hex"),
            address: v["address"].as_str().unwrap().to_string(),
        }
    }

    /// Writes `testdata/endpoint-proof-rust.json` for the Go verifier. Run once
    /// with `cargo test -p agent-core write_rust_vector -- --ignored`.
    #[test]
    fn the_challenge_limit_is_per_source_and_per_window() {
        let mut l = ChallengeLimiter::new(2, 1000, std::time::Duration::from_secs(60));
        let t0 = std::time::Instant::now();
        assert!(l.allow("a", t0) && l.allow("a", t0));
        assert!(
            !l.allow("a", t0),
            "the third challenge in the window is refused"
        );
        assert!(l.allow("b", t0), "another source is not affected");
        assert!(
            l.allow("a", t0 + std::time::Duration::from_secs(61)),
            "a new window resets the count"
        );
    }

    #[test]
    fn a_foreign_genesis_or_account_is_refused() {
        let k = key();
        let c = fixed_challenge();
        let leases: HashSet<u64> = [c.lease].into_iter().collect();
        let mut foreign_genesis = c.genesis;
        foreign_genesis[0] ^= 0xff;
        assert_eq!(
            answer(
                &k,
                &pub_map(&leases, &c.address),
                &foreign_genesis,
                &c.account,
                &c
            ),
            Err(ProofError::ForeignGenesis)
        );
        let mut foreign_account = c.account;
        foreign_account[0] ^= 0xff;
        assert_eq!(
            answer(
                &k,
                &pub_map(&leases, &c.address),
                &c.genesis,
                &foreign_account,
                &c
            ),
            Err(ProofError::ForeignAccount)
        );
    }

    #[test]
    fn the_total_cap_holds_across_distinct_sources_and_ipv6_is_keyed_by_64() {
        let mut l = ChallengeLimiter::new(5, 100, std::time::Duration::from_secs(60));
        let t0 = std::time::Instant::now();
        let allowed = (0..20_000)
            .filter(|i| l.allow(&format!("198.51.{}.{}:1", i / 256, i % 256), t0))
            .count();
        assert_eq!(allowed, 100, "the total cap must hold for distinct sources");

        let mut v6 = ChallengeLimiter::new(2, 1000, std::time::Duration::from_secs(60));
        assert!(v6.allow("[2001:db8:1:1::1]:1", t0) && v6.allow("[2001:db8:1:1::2]:1", t0));
        assert!(
            !v6.allow("[2001:db8:1:1::3]:1", t0),
            "one /64 shares its allowance"
        );
    }

    #[test]
    #[ignore]
    fn write_rust_vector() {
        let k = key();
        let c = fixed_challenge();
        let leases: HashSet<u64> = [c.lease].into_iter().collect();
        let sig = answer(
            &k,
            &pub_map(&leases, &c.address),
            &c.genesis,
            &c.account,
            &c,
        )
        .unwrap();
        let v = serde_json::json!({
            "public_key_hex": hex::encode(k.public_key()),
            "nonce_hex": hex::encode(c.nonce),
            "genesis_hex": hex::encode(c.genesis),
            "account_hex": hex::encode(c.account),
            "lease": c.lease,
            "finalized_block": c.finalized_block,
            "finalized_block_hash_hex": hex::encode(c.finalized_block_hash),
            "address": c.address,
            "message_hex": hex::encode(c.message().unwrap()),
            "signature_hex": hex::encode(sig),
        });
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/endpoint-proof-rust.json"
            ),
            serde_json::to_string_pretty(&v).unwrap() + "\n",
        )
        .unwrap();
    }

    /// GR1: a challenge for the lease's own host and port is answered; the same
    /// host with another port, or another lease's port, is refused.
    #[test]
    fn the_responder_answers_only_the_published_port_of_the_lease() {
        let k = key();
        let c = fixed_challenge();
        let mut published = std::collections::HashMap::new();
        published.insert(c.lease, c.address.clone());
        assert!(answer(&k, &published, &c.genesis, &c.account, &c).is_ok());

        let other_port = Challenge {
            address: "8.8.8.8:8080".into(),
            ..c.clone()
        };
        assert!(matches!(
            answer(&k, &published, &c.genesis, &c.account, &other_port),
            Err(ProofError::ForeignAddress { .. })
        ));

        let other_lease = Challenge {
            lease: c.lease + 1,
            ..c.clone()
        };
        assert!(matches!(
            answer(&k, &published, &c.genesis, &c.account, &other_lease),
            Err(ProofError::ForeignLease(_))
        ));
    }
}
