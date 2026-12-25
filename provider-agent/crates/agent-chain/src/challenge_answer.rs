//! The Agent's answer to a gateway's endpoint-ownership challenge (ADR-069 Amendment 6).
//!
//! The relay has already checked the frame and the gateway's signature. The Agent checks them
//! again, from its own state and from finalized chain state: its genesis and account, the lease
//! it runs now, the host:port it publishes for that lease, the expiry, the gateway's transport key
//! as the registry holds it, the signature, the nonce, and its own limits. Only then does it sign.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use agent_core::challenge_gate::{
    ChallengeGate, GatewayEntry, SignedChallenge, MAX_CHALLENGE_LIFETIME_SECS,
};
use agent_core::composite::CompositeKeyPair;
use agent_core::endpoint_proof::{self, Challenge};
use agent_core::provider_key_statement::sign_statement_v2;

use crate::gateway_registry::read_gateway_entry;
use crate::relay_link::ChallengeAnswerer;
use crate::rotation::key_in_force;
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
    /// The statement budget (statement-wire.md, section 5). Its own lock, never held across a read.
    statements: Mutex<StatementBudget>,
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
            statements: Mutex::new(StatementBudget::default()),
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

/// Statements a gateway may be given: 10 a minute per gateway, 60 a minute in all (statement-wire.md,
/// section 5). A request refused by the budget spends nothing.
pub const STATEMENTS_PER_GATEWAY: usize = 10;
pub const STATEMENTS_TOTAL: usize = 60;
const STATEMENT_WINDOW_SECS: u64 = 60;
/// How far ahead of this Agent's clock a statement request's expiry may be (statement-wire.md, section 1).
pub const STATEMENT_MAX_LIFETIME_SECS: u64 = 60;

/// The statement budget: a sliding window of one minute, per gateway and in all.
#[derive(Default)]
pub struct StatementBudget {
    per_gateway: HashMap<[u8; 32], VecDeque<u64>>,
    total: VecDeque<u64>,
}

fn prune(window: &mut VecDeque<u64>, now: u64) {
    while window
        .front()
        .is_some_and(|at| now.saturating_sub(*at) >= STATEMENT_WINDOW_SECS)
    {
        window.pop_front();
    }
}

impl StatementBudget {
    /// Takes one statement for `gateway` at `now` (unix seconds), or refuses when either budget is spent.
    pub fn take(&mut self, gateway: [u8; 32], now: u64) -> bool {
        prune(&mut self.total, now);
        let window = self.per_gateway.entry(gateway).or_default();
        prune(window, now);
        if window.len() >= STATEMENTS_PER_GATEWAY || self.total.len() >= STATEMENTS_TOTAL {
            return false;
        }
        window.push_back(now);
        self.total.push_back(now);
        true
    }
}

/// Whether a statement request's expiry is in force and not too far ahead (statement-wire.md, section 1).
pub fn statement_expiry_ok(expires: u64, wall: u64) -> bool {
    expires > wall && expires <= wall.saturating_add(STATEMENT_MAX_LIFETIME_SECS)
}

#[async_trait::async_trait]
impl ChallengeAnswerer for GatewayChallenges {
    async fn statement(&self, _lease: u64, gateway: [u8; 32], expires: u64) -> Option<Vec<u8>> {
        // The relay has checked that this Agent runs the lease before it asks.
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if !statement_expiry_ok(expires, wall) {
            return None;
        }
        let admitted = self.statements.lock().ok()?.take(gateway, wall);
        if !admitted {
            return None;
        }
        // Version 2 binds the account and the counter. Both are read with the key in force at one finalized
        // head. An Agent that holds a key the chain no longer has in force has no statement to give.
        let chain = self.chain.as_ref()?;
        let own: [u8; 32] = self.key.public_key().get(..32)?.try_into().ok()?;
        let (present, rotations) = key_in_force(&**chain, &self.account).await.ok()?;
        if present != own {
            return None;
        }
        sign_statement_v2(&self.key, &self.genesis, &self.account, rotations).ok()
    }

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

#[cfg(test)]
mod statement_tests {
    use super::*;
    use agent_core::composite::ParamSet;
    use agent_core::provider_key_statement::{statement_v2_len, verify_statement_v2};
    use ed25519_dalek::{Signature, SigningKey, Verifier};

    const VECTOR: &str = include_str!(
        "../../../../control-plane/internal/challengeframe/testdata/statement-wire.json"
    );

    fn vector() -> serde_json::Value {
        serde_json::from_str(VECTOR).expect("the statement vector is JSON")
    }

    fn field(v: &serde_json::Value, name: &str) -> Vec<u8> {
        hex::decode(v[name].as_str().expect("a hex field")).expect("hex")
    }

    #[test]
    fn the_vector_statement_has_the_fixed_length_binds_the_genesis_and_verifies() {
        let v = vector();
        let statement = field(&v, "statement_hex");
        assert_eq!(statement.len(), statement_v2_len());
        assert_eq!(statement.len(), 5433);
        // Version word (4), then genesis (32), account (32), counter (8).
        assert_eq!(&statement[4..36], field(&v, "genesis_hex").as_slice());
        assert_eq!(&statement[36..68], field(&v, "account_hex").as_slice());
        let key =
            CompositeKeyPair::from_seed(ParamSet::Composite65, &field(&v, "provider_seed_hex"))
                .expect("the vector's provider seed");
        let parts = verify_statement_v2(&statement).expect("the vector verifies");
        assert_eq!(parts.public, key.public_key());
        assert_eq!(parts.rotations, v["rotations"].as_u64().expect("a counter"));
    }

    #[test]
    fn the_vector_fingerprint_is_the_blake2b_of_the_composite_key() {
        let v = vector();
        let public = field(&v, "composite_public_hex");
        assert_eq!(public.len(), 1984, "Ed25519 plus ML-DSA-65 public key");
        let fingerprint = field(&v, "fingerprint_hex");
        assert_eq!(
            CompositeKeyPair::from_seed(ParamSet::Composite65, &field(&v, "provider_seed_hex"))
                .unwrap()
                .short_id()
                .to_vec(),
            fingerprint
        );
        assert_eq!(
            agent_core::composite::short_id(&public).to_vec(),
            fingerprint
        );
    }

    #[test]
    fn the_vector_reply_is_a_length_then_the_statement() {
        let v = vector();
        let reply = field(&v, "reply_hex");
        assert_eq!(u16::from_be_bytes([reply[0], reply[1]]) as usize, 5433);
        assert_eq!(&reply[2..], field(&v, "statement_hex").as_slice());
    }

    #[test]
    fn the_vector_request_has_the_documented_layout_and_a_valid_gateway_signature() {
        let v = vector();
        let request = field(&v, "request_hex");
        assert_eq!(request.len(), 113);
        assert_eq!(request[0], 0x03);
        assert_eq!(&request[1..33], field(&v, "gateway_account_hex").as_slice());
        let lease = u64::from_be_bytes(request[33..41].try_into().unwrap());
        let expires = u64::from_be_bytes(request[41..49].try_into().unwrap());
        assert_eq!(lease, v["lease"].as_u64().unwrap());
        assert_eq!(expires, v["expires"].as_u64().unwrap());
        let seed: [u8; 32] = field(&v, "gateway_seed_hex").try_into().unwrap();
        let signing = SigningKey::from_bytes(&seed);
        assert_eq!(
            signing.verifying_key().to_bytes().as_slice(),
            field(&v, "gateway_account_hex").as_slice()
        );
        let mut message = b"openinfra/gateway-statement-auth/v1\0".to_vec();
        message.extend_from_slice(&request[1..33]);
        message.extend_from_slice(&request[41..49]);
        message.extend_from_slice(&request[33..41]);
        let signature: [u8; 64] = request[49..113].try_into().unwrap();
        signing
            .verifying_key()
            .verify(&message, &Signature::from_bytes(&signature))
            .expect("the vector's request is signed by the gateway's transport key");
    }

    #[test]
    fn a_gateway_is_given_at_most_ten_statements_a_minute() {
        let mut budget = StatementBudget::default();
        let gateway = [7u8; 32];
        for _ in 0..STATEMENTS_PER_GATEWAY {
            assert!(budget.take(gateway, 100));
        }
        assert!(!budget.take(gateway, 100), "the eleventh is refused");
        assert!(
            budget.take([8u8; 32], 100),
            "another gateway has its own budget"
        );
        assert!(budget.take(gateway, 160), "the window has passed");
    }

    #[test]
    fn the_total_is_sixty_a_minute_across_gateways() {
        let mut budget = StatementBudget::default();
        let mut given = 0;
        for i in 0..20u8 {
            for _ in 0..STATEMENTS_PER_GATEWAY {
                if budget.take([i; 32], 5) {
                    given += 1;
                }
            }
        }
        assert_eq!(given, STATEMENTS_TOTAL);
    }

    #[test]
    fn an_expiry_must_be_in_force_and_at_most_a_minute_ahead() {
        assert!(statement_expiry_ok(130, 100));
        assert!(
            !statement_expiry_ok(100, 100),
            "an expired request is refused"
        );
        assert!(
            !statement_expiry_ok(161, 100),
            "an expiry more than 60 s ahead is refused"
        );
    }
}

#[cfg(test)]
mod chain_statement_tests {
    use super::*;
    use crate::codec::map_storage_key;
    use crate::verifier::{
        ChainError, ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
    };
    use agent_core::challenge_gate::{AgentIdentity, DEFAULT_MAX_AGE_BLOCKS};
    use agent_core::composite::ParamSet;
    use agent_core::provider_key_statement::verify_statement_v2;
    use std::collections::HashMap;
    use std::time::Duration;

    const GATEWAY: [u8; 32] = [3; 32];

    /// A finalized chain holding only the storage the statement reads.
    struct KeyChain {
        storage: HashMap<Vec<u8>, Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl ChainVerifier for KeyChain {
        fn source_name(&self) -> &'static str {
            "statement-test"
        }

        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            Ok(FinalizedHead {
                hash: [7; 32],
                number: 100,
            })
        }

        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            Ok(RuntimeVersionInfo {
                spec_version: 14,
                transaction_version: 7,
            })
        }

        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            Ok(LagStatus {
                finalized: FinalizedHead {
                    hash: [7; 32],
                    number: 100,
                },
                announced: None,
                finalized_head_stale: None,
            })
        }

        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(self.storage.get(key).cloned())
        }

        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            Ok(Vec::new())
        }

        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([1; 32])
        }

        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(0)
        }

        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            Err(ChainError::Source(
                "the statement test submits nothing".to_owned(),
            ))
        }

        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            ExpectedRuntimeVersion {
                spec_version: 14,
                transaction_version: 7,
            }
        }

        fn max_finality_lag(&self) -> u64 {
            20
        }

        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(60)
        }
    }

    /// A chain where `account` has `present` in force after `rotations` changes.
    fn chain_with(account: [u8; 32], present: [u8; 32], rotations: u32) -> Arc<dyn ChainVerifier> {
        let mut storage = HashMap::new();
        storage.insert(
            map_storage_key("Keys", "CurrentKey", &account),
            present.to_vec(),
        );
        storage.insert(
            map_storage_key("Keys", "Rotations", &account),
            rotations.to_le_bytes().to_vec(),
        );
        Arc::new(KeyChain { storage })
    }

    fn answerer(chain: Option<Arc<dyn ChainVerifier>>) -> GatewayChallenges {
        let gate = ChallengeGate::new(
            AgentIdentity {
                genesis: [1; 32],
                account: [2; 32],
                address: "192.0.2.10:40001".into(),
                leases: HashSet::from([5]),
            },
            0,
            10,
            100,
            DEFAULT_MAX_AGE_BLOCKS,
            Duration::from_secs(60),
        );
        let key = CompositeKeyPair::from_seed(ParamSet::Composite65, &[7u8; 64]).unwrap();
        GatewayChallenges::new(gate, key, [1; 32], [2; 32], chain)
    }

    fn own_ed25519() -> [u8; 32] {
        let key = CompositeKeyPair::from_seed(ParamSet::Composite65, &[7u8; 64]).unwrap();
        key.public_key()[..32].try_into().unwrap()
    }

    fn expires() -> u64 {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        wall + 30
    }

    #[tokio::test]
    async fn a_statement_carries_the_account_and_the_counter_in_force() {
        let answer = answerer(Some(chain_with([2; 32], own_ed25519(), 3)));
        let statement = answer
            .statement(5, GATEWAY, expires())
            .await
            .expect("a statement");
        let parts = verify_statement_v2(&statement).expect("version 2 verifies");
        assert_eq!(
            (parts.genesis, parts.account, parts.rotations),
            ([1; 32], [2; 32], 3)
        );
    }

    #[tokio::test]
    async fn a_key_the_chain_no_longer_has_in_force_gets_no_statement() {
        let answer = answerer(Some(chain_with([2; 32], [9; 32], 1)));
        assert!(answer.statement(5, GATEWAY, expires()).await.is_none());
    }

    #[tokio::test]
    async fn without_a_chain_there_is_no_statement() {
        assert!(answerer(None)
            .statement(5, GATEWAY, expires())
            .await
            .is_none());
    }
}
