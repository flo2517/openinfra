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

use std::collections::HashSet;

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

/// The responder's side. Signs only for its own address and its own leases.
pub fn answer(
    key: &CompositeKeyPair,
    own_address: &str,
    own_leases: &HashSet<u64>,
    challenge: &Challenge,
) -> Result<Vec<u8>, ProofError> {
    if challenge.address != own_address {
        return Err(ProofError::ForeignAddress {
            challenged: challenge.address.clone(),
            own: own_address.to_string(),
        });
    }
    if !own_leases.contains(&challenge.lease) {
        return Err(ProofError::ForeignLease(challenge.lease));
    }
    let msg = challenge.message()?;
    key.sign(PROOF_CONTEXT, &msg)
        .map_err(|_| ProofError::Refused)
}

/// Bounds the challenges one source may make this Agent answer in a window.
/// A challenge from an arbitrary party must not make the Agent sign at will.
pub struct ChallengeLimiter {
    max: u32,
    window: std::time::Duration,
    counts: std::collections::HashMap<String, (std::time::Instant, u32)>,
}

impl ChallengeLimiter {
    pub fn new(max: u32, window: std::time::Duration) -> Self {
        Self {
            max,
            window,
            counts: Default::default(),
        }
    }

    /// Records one challenge from `source` and reports whether it may be answered.
    pub fn allow(&mut self, source: &str, now: std::time::Instant) -> bool {
        if self.counts.len() > 10_000 {
            self.counts.clear();
        }
        let entry = self.counts.entry(source.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= self.max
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
        let sig = answer(&k, &c.address, &leases, &c).unwrap();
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
            answer(&k, "1.1.1.1:443", &leases, &c),
            Err(ProofError::ForeignAddress { .. })
        ));
        let other: HashSet<u64> = [99].into_iter().collect();
        assert_eq!(
            answer(&k, &c.address, &other, &c),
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
        let mut l = ChallengeLimiter::new(2, std::time::Duration::from_secs(60));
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
    #[ignore]
    fn write_rust_vector() {
        let k = key();
        let c = fixed_challenge();
        let leases: HashSet<u64> = [c.lease].into_iter().collect();
        let sig = answer(&k, &c.address, &leases, &c).unwrap();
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
}
