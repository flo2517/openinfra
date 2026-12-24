//! The Agent's answer to a gateway's endpoint-ownership challenge (ADR-069 Amendment 6).
//!
//! The relay has already checked the frame and the gateway's signature. The Agent checks them
//! again, from its own state and from finalized chain state: its genesis and account, the lease
//! it runs now, the host:port it publishes for that lease, the expiry, the gateway's transport key
//! as the registry holds it, the signature, the nonce, and its own limits. Only then does it sign.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use agent_core::challenge_gate::{
    ChallengeGate, GatewayEntry, SignedChallenge, MAX_CHALLENGE_LIFETIME_SECS,
};
use agent_core::composite::CompositeKeyPair;
use agent_core::endpoint_proof::{self, Challenge};

use crate::gateway_registry::read_gateway_entry;
use crate::relay_link::ChallengeAnswerer;
use crate::verifier::ChainVerifier;

/// Answers challenges for one Agent. The gate holds its nonces and budgets, and the lock is held
/// only while the gate runs, never across a chain read.
pub struct GatewayChallenges {
    gate: Mutex<ChallengeGate>,
    key: CompositeKeyPair,
    genesis: [u8; 32],
    account: [u8; 32],
    /// The finalized chain the registry entry and head are read from. None refuses every answer.
    chain: Option<Arc<dyn ChainVerifier>>,
}

impl GatewayChallenges {
    pub fn new(
        gate: ChallengeGate,
        key: CompositeKeyPair,
        genesis: [u8; 32],
        account: [u8; 32],
        chain: Option<Arc<dyn ChainVerifier>>,
    ) -> Self {
        Self {
            gate: Mutex::new(gate),
            key,
            genesis,
            account,
            chain,
        }
    }

    /// The checks that need no chain read, and the signature. `published` is the host:port this
    /// Agent publishes for `lease` from its own state, or None when it does not run the lease.
    /// `entry` is the gateway's registry entry at the finalized `head`; `wall_unix` is this
    /// Agent's clock.
    #[allow(clippy::too_many_arguments)]
    pub fn answer_with(
        &self,
        entry: GatewayEntry,
        head: u64,
        wall_unix: u64,
        lease: u64,
        published: Option<&str>,
        gateway: [u8; 32],
        expires: u64,
        msg: &[u8],
        sig: &[u8; 64],
    ) -> Option<Vec<u8>> {
        // A lease this Agent does not run has nothing published, so nothing is answered.
        let host_port = published?;
        // Point 6: the message must parse, name this lease and the host:port it publishes for it.
        let challenge = Challenge::from_message(msg)?;
        if challenge.lease != lease || challenge.address != host_port {
            return None;
        }
        // The gate checks the genesis, the account, the lease being run, the address, the expiry,
        // the registry entry (bonded, key matching), the signature, the nonce and its budgets.
        let signed = SignedChallenge {
            gateway_account: gateway,
            transport_key: entry.transport_key,
            expires,
            signature: *sig,
        };
        {
            let mut gate = self.gate.lock().ok()?;
            gate.set_lease_view(host_port, HashSet::from([lease]));
            gate.admit(
                Some(entry),
                signed,
                &challenge,
                head,
                wall_unix,
                Instant::now(),
            )
            .ok()?;
        }
        // The signature covers only the fixed structure, for the one lease this Agent published.
        let published = HashMap::from([(lease, host_port.to_string())]);
        endpoint_proof::answer(
            &self.key,
            &published,
            &self.genesis,
            &self.account,
            &challenge,
        )
        .ok()
    }
}

#[async_trait::async_trait]
impl ChallengeAnswerer for GatewayChallenges {
    async fn answer(
        &self,
        lease: u64,
        host_port: &str,
        gateway: [u8; 32],
        expires: u64,
        msg: &[u8],
        sig: &[u8; 64],
    ) -> Option<Vec<u8>> {
        // CG4: the checks that need no chain read come first, so a frame that cannot pass costs no read.
        let challenge = Challenge::from_message(msg)?;
        if challenge.lease != lease || challenge.address != host_port {
            return None;
        }
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if expires < wall || expires > wall.saturating_add(MAX_CHALLENGE_LIFETIME_SECS) {
            return None;
        }
        if self.gate.lock().ok()?.has_seen(&challenge.nonce) {
            return None;
        }
        let chain = self.chain.as_ref()?;
        // The gateway's key is read by the Agent itself from finalized state, never taken from the relay.
        let entry = read_gateway_entry(chain.as_ref(), &gateway).await.ok()??;
        let head = chain.finalized_head().await.ok()?.number;
        self.answer_with(
            entry,
            head,
            wall,
            lease,
            Some(host_port),
            gateway,
            expires,
            msg,
            sig,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::challenge_gate::{auth_message, AgentIdentity, DEFAULT_MAX_AGE_BLOCKS};
    use agent_core::composite::ParamSet;
    use ed25519_dalek::{Signer, SigningKey};
    use std::time::Duration;

    const EXP: u64 = 1_800_000_000;
    const WALL: u64 = 1_799_999_990;
    const HOST: &str = "192.0.2.10:40001";

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[7u8; 64]).unwrap()
    }

    fn agent(lease: u64) -> GatewayChallenges {
        let gate = ChallengeGate::new(
            AgentIdentity {
                genesis: [1; 32],
                account: [2; 32],
                address: HOST.into(),
                leases: HashSet::from([lease]),
            },
            0,
            10,
            100,
            DEFAULT_MAX_AGE_BLOCKS,
            Duration::from_secs(60),
        );
        GatewayChallenges::new(gate, key(), [1; 32], [2; 32], None)
    }

    fn message(lease: u64, address: &str) -> Vec<u8> {
        Challenge {
            nonce: [9; 32],
            genesis: [1; 32],
            account: [2; 32],
            lease,
            finalized_block: 100,
            finalized_block_hash: [3; 32],
            address: address.into(),
        }
        .message()
        .unwrap()
    }

    fn signed(sk: &SigningKey, msg: &[u8]) -> [u8; 64] {
        let tk = sk.verifying_key().to_bytes();
        let challenge = Challenge::from_message(msg).unwrap();
        let auth = auth_message(&[5; 32], &tk, EXP, &challenge).unwrap();
        sk.sign(&auth).to_bytes()
    }

    fn entry(sk: &SigningKey) -> GatewayEntry {
        GatewayEntry {
            transport_key: sk.verifying_key().to_bytes(),
            bond: 100,
        }
    }

    #[test]
    fn a_challenge_message_reads_back_exactly() {
        let msg = message(9, HOST);
        let c = Challenge::from_message(&msg).unwrap();
        assert_eq!(c.message().unwrap(), msg);
        assert!(Challenge::from_message(&msg[..msg.len() - 1]).is_none());
    }

    #[test]
    fn a_valid_challenge_is_answered_once_and_a_replay_is_refused() {
        let sk = SigningKey::from_bytes(&[4; 32]);
        let a = agent(9);
        let msg = message(9, HOST);
        let sig = signed(&sk, &msg);
        let first = a.answer_with(
            entry(&sk),
            100,
            WALL,
            9,
            Some(HOST),
            [5; 32],
            EXP,
            &msg,
            &sig,
        );
        assert!(first.is_some(), "a valid challenge got no answer");
        let replay = a.answer_with(
            entry(&sk),
            100,
            WALL,
            9,
            Some(HOST),
            [5; 32],
            EXP,
            &msg,
            &sig,
        );
        assert!(replay.is_none(), "a replayed nonce was answered");
    }

    #[test]
    fn a_lease_this_agent_does_not_run_is_refused() {
        let sk = SigningKey::from_bytes(&[4; 32]);
        let a = agent(9);
        let msg = message(10, HOST);
        let sig = signed(&sk, &msg);
        assert!(a
            .answer_with(entry(&sk), 100, WALL, 10, None, [5; 32], EXP, &msg, &sig)
            .is_none());
    }

    #[test]
    fn another_leases_address_is_refused() {
        let sk = SigningKey::from_bytes(&[4; 32]);
        let a = agent(9);
        let msg = message(9, "192.0.2.99:40001");
        let sig = signed(&sk, &msg);
        assert!(a
            .answer_with(
                entry(&sk),
                100,
                WALL,
                9,
                Some(HOST),
                [5; 32],
                EXP,
                &msg,
                &sig
            )
            .is_none());
    }

    #[test]
    fn an_expired_or_far_future_challenge_is_refused() {
        let sk = SigningKey::from_bytes(&[4; 32]);
        let a = agent(9);
        let msg = message(9, HOST);
        let past = WALL - 100;
        let sig = signed(&sk, &msg);
        assert!(a
            .answer_with(
                entry(&sk),
                100,
                WALL,
                9,
                Some(HOST),
                [5; 32],
                past,
                &msg,
                &sig
            )
            .is_none());
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        let sk = SigningKey::from_bytes(&[4; 32]);
        let other = SigningKey::from_bytes(&[6; 32]);
        let a = agent(9);
        let msg = message(9, HOST);
        let sig = signed(&other, &msg);
        assert!(a
            .answer_with(
                entry(&sk),
                100,
                WALL,
                9,
                Some(HOST),
                [5; 32],
                EXP,
                &msg,
                &sig
            )
            .is_none());
    }

    #[test]
    fn an_unbonded_gateway_is_refused() {
        let sk = SigningKey::from_bytes(&[4; 32]);
        let a = agent(9);
        let msg = message(9, HOST);
        let sig = signed(&sk, &msg);
        let unbonded = GatewayEntry {
            bond: 0,
            ..entry(&sk)
        };
        assert!(a
            .answer_with(unbonded, 100, WALL, 9, Some(HOST), [5; 32], EXP, &msg, &sig)
            .is_none());
    }
}
