//! GP3b: who may make an Agent answer an endpoint-ownership challenge
//! (ADR-069 Amendment 1).
//!
//! An Agent that answers challenges on a reachable port must not sign for just
//! anyone, or an attacker can use up the budget and get a provider's replicas
//! dropped from routing. So a challenge is admitted only when:
//!
//! 1. it is authenticated by a registered gateway: the gateway's account is in
//!    the gateway registry, and the signature is by that gateway's transport key
//!    (an Ed25519 public key, 32 bytes, as the registry stores it);
//! 2. it is new: its nonce has not been seen in the window (no replay);
//! 3. the gateway is within its own budget for the window.
//!
//! Unsigned challenges are refused. There is no shared budget for them, so an
//! unregistered party cannot consume anything the registered gateways need.
//!
//! The registry lookup is a trait. The Agent does not read chain state yet
//! (ADR-044 §2 lists its reads), so the production implementation that reads
//! finalized `pallet-gateway` state waits for that scope to be accepted.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::endpoint_proof::Challenge;

/// Domain tag of the gateway's authentication signature. It differs from the
/// ownership-proof context, so one signature cannot be used as the other.
pub const CHALLENGE_AUTH_DOMAIN: &[u8] = b"openinfra/gateway-challenge-auth/v1\0";

/// Looks up a registered gateway's transport key by its account, from finalized state.
pub trait GatewayRegistry {
    fn transport_key(&self, gateway_account: &[u8; 32]) -> Option<[u8; 32]>;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GateError {
    #[error("the gateway is not registered")]
    Unregistered,
    #[error("the gateway's signature does not verify")]
    BadSignature,
    #[error("the challenge nonce was seen in this window")]
    Replay,
    #[error("the gateway is over its challenge budget for this window")]
    OverBudget,
}

/// The bytes a gateway signs to authenticate a challenge.
pub fn auth_message(
    gateway_account: &[u8; 32],
    challenge: &Challenge,
) -> Result<Vec<u8>, crate::endpoint_proof::ProofError> {
    let mut m = Vec::with_capacity(CHALLENGE_AUTH_DOMAIN.len() + 32 + 200);
    m.extend_from_slice(CHALLENGE_AUTH_DOMAIN);
    m.extend_from_slice(gateway_account);
    m.extend_from_slice(&challenge.message()?);
    Ok(m)
}

/// Admits signed challenges, each registered gateway within its own budget.
pub struct ChallengeGate<R: GatewayRegistry> {
    registry: R,
    per_gateway: u32,
    window: Duration,
    budgets: HashMap<[u8; 32], (Instant, u32)>,
    seen_nonces: HashMap<[u8; 32], Instant>,
}

impl<R: GatewayRegistry> ChallengeGate<R> {
    pub fn new(registry: R, per_gateway: u32, window: Duration) -> Self {
        Self {
            registry,
            per_gateway,
            window,
            budgets: HashMap::new(),
            seen_nonces: HashMap::new(),
        }
    }

    /// Admits a challenge from `gateway_account`, authenticated by `signature`.
    /// A refused challenge is not answered and spends no budget of anyone else.
    pub fn admit(
        &mut self,
        gateway_account: &[u8; 32],
        challenge: &Challenge,
        signature: &[u8; 64],
        now: Instant,
    ) -> Result<(), GateError> {
        // Prune expired state, bounded.
        if self.seen_nonces.len() > 100_000 {
            self.seen_nonces.clear();
        }
        self.seen_nonces
            .retain(|_, t| now.duration_since(*t) < self.window);

        let transport_key = self
            .registry
            .transport_key(gateway_account)
            .ok_or(GateError::Unregistered)?;
        let vk = VerifyingKey::from_bytes(&transport_key).map_err(|_| GateError::BadSignature)?;
        let msg = auth_message(gateway_account, challenge).map_err(|_| GateError::BadSignature)?;
        vk.verify(&msg, &Signature::from_bytes(signature))
            .map_err(|_| GateError::BadSignature)?;

        if self.seen_nonces.contains_key(&challenge.nonce) {
            return Err(GateError::Replay);
        }

        let entry = self.budgets.entry(*gateway_account).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_gateway {
            return Err(GateError::OverBudget);
        }
        entry.1 += 1;
        self.seen_nonces.insert(challenge.nonce, now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    struct Reg(HashMap<[u8; 32], [u8; 32]>);
    impl GatewayRegistry for Reg {
        fn transport_key(&self, a: &[u8; 32]) -> Option<[u8; 32]> {
            self.0.get(a).copied()
        }
    }

    fn challenge(nonce: u8) -> Challenge {
        Challenge {
            nonce: [nonce; 32],
            genesis: [1; 32],
            account: [2; 32],
            lease: 9,
            finalized_block: 10,
            finalized_block_hash: [3; 32],
            address: "8.8.8.8:443".into(),
        }
    }

    fn gateway(seed: u8) -> ([u8; 32], SigningKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        ([seed; 32], sk)
    }

    fn sign(sk: &SigningKey, account: &[u8; 32], c: &Challenge) -> [u8; 64] {
        sk.sign(&auth_message(account, c).unwrap()).to_bytes()
    }

    fn gate(gateways: &[([u8; 32], SigningKey)], per_gateway: u32) -> ChallengeGate<Reg> {
        let map = gateways
            .iter()
            .map(|(a, sk)| (*a, sk.verifying_key().to_bytes()))
            .collect();
        ChallengeGate::new(Reg(map), per_gateway, Duration::from_secs(60))
    }

    #[test]
    fn a_registered_gateway_is_admitted() {
        let gw = gateway(5);
        let mut g = gate(std::slice::from_ref(&gw), 10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        assert_eq!(g.admit(&gw.0, &c, &sig, Instant::now()), Ok(()));
    }

    #[test]
    fn an_unregistered_account_is_refused() {
        let gw = gateway(5);
        let mut g = gate(&[], 10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        assert_eq!(
            g.admit(&gw.0, &c, &sig, Instant::now()),
            Err(GateError::Unregistered)
        );
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        let gw = gateway(5);
        let other = gateway(6);
        let mut g = gate(std::slice::from_ref(&gw), 10);
        let c = challenge(1);
        let sig = sign(&other.1, &gw.0, &c);
        assert_eq!(
            g.admit(&gw.0, &c, &sig, Instant::now()),
            Err(GateError::BadSignature)
        );
    }

    #[test]
    fn a_signature_does_not_transfer_to_another_challenge() {
        let gw = gateway(5);
        let mut g = gate(std::slice::from_ref(&gw), 10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        let other = challenge(2);
        assert_eq!(
            g.admit(&gw.0, &other, &sig, Instant::now()),
            Err(GateError::BadSignature)
        );
    }

    #[test]
    fn a_replayed_nonce_is_refused_within_the_window() {
        let gw = gateway(5);
        let mut g = gate(std::slice::from_ref(&gw), 10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        let t0 = Instant::now();
        assert_eq!(g.admit(&gw.0, &c, &sig, t0), Ok(()));
        assert_eq!(g.admit(&gw.0, &c, &sig, t0), Err(GateError::Replay));
    }

    #[test]
    fn a_gateway_exhausts_only_its_own_budget() {
        let a = gateway(5);
        let b = gateway(6);
        let mut g = gate(&[a.clone(), b.clone()], 2);
        let t0 = Instant::now();
        for n in 1..=2u8 {
            let c = challenge(n);
            assert_eq!(g.admit(&a.0, &c, &sign(&a.1, &a.0, &c), t0), Ok(()));
        }
        let c3 = challenge(3);
        assert_eq!(
            g.admit(&a.0, &c3, &sign(&a.1, &a.0, &c3), t0),
            Err(GateError::OverBudget)
        );
        // The other registered gateway is not affected.
        let cb = challenge(4);
        assert_eq!(g.admit(&b.0, &cb, &sign(&b.1, &b.0, &cb), t0), Ok(()));
    }

    #[test]
    fn the_budget_renews_after_the_window() {
        let a = gateway(5);
        let mut g = gate(std::slice::from_ref(&a), 1);
        let t0 = Instant::now();
        let c1 = challenge(1);
        assert_eq!(g.admit(&a.0, &c1, &sign(&a.1, &a.0, &c1), t0), Ok(()));
        let c2 = challenge(2);
        let later = t0 + Duration::from_secs(61);
        assert_eq!(g.admit(&a.0, &c2, &sign(&a.1, &a.0, &c2), later), Ok(()));
    }

    fn hex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    fn hexvec(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The Go gateway's signature, checked here (GP3b cross-language vector).
    #[test]
    fn verifies_the_go_auth_vector() {
        let raw = include_str!("../testdata/gateway-auth-go.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let c = Challenge {
            nonce: hex32(&s("nonce")),
            genesis: hex32(&s("genesis")),
            account: hex32(&s("account")),
            lease: v["lease"].as_u64().unwrap(),
            finalized_block: v["block"].as_u64().unwrap(),
            finalized_block_hash: hex32(&s("block_hash")),
            address: s("address"),
        };
        let account = hex32(&s("account"));
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&hex32(&s("public"))).unwrap();
        assert_eq!(auth_message(&account, &c).unwrap(), hexvec(&s("message")));
        let sig: [u8; 64] = hexvec(&s("signature")).try_into().unwrap();
        vk.verify_strict(
            &auth_message(&account, &c).unwrap(),
            &Signature::from_bytes(&sig),
        )
        .expect("the Go vector verifies in Rust");
    }

    /// Rust signs the same message with the same seed and must reproduce the
    /// Go signature byte for byte (Ed25519 is deterministic), so Go verifies
    /// what Rust produces too.
    #[test]
    fn rust_reproduces_the_go_auth_signature() {
        use ed25519_dalek::Signer;
        let raw = include_str!("../testdata/gateway-auth-go.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let seed: [u8; 32] = hexvec(&s("seed")).try_into().unwrap();
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let c = Challenge {
            nonce: hex32(&s("nonce")),
            genesis: hex32(&s("genesis")),
            account: hex32(&s("account")),
            lease: v["lease"].as_u64().unwrap(),
            finalized_block: v["block"].as_u64().unwrap(),
            finalized_block_hash: hex32(&s("block_hash")),
            address: s("address"),
        };
        let account = hex32(&s("account"));
        let sig = sk.sign(&auth_message(&account, &c).unwrap());
        assert_eq!(sig.to_bytes().to_vec(), hexvec(&s("signature")));
    }
}
