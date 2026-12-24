//! GP3b and GP3c: who may make an Agent answer an endpoint-ownership challenge
//! (ADR-069 Amendment 1).
//!
//! An Agent that answers challenges on a reachable port must not sign for just
//! anyone. A challenge is admitted only when, in this order:
//!
//! 1. it targets this Agent: genesis, account, address and lease are the Agent's
//!    own (GP3c). A challenge made for another Agent costs nothing here;
//! 2. it is fresh: its finalized block is not in the future and not older than
//!    `max_age_blocks` (GP3c). A stale challenge is refused, so its nonce must be
//!    kept only for as long as a challenge can still be fresh;
//! 3. it is signed by a registered gateway: the signature by the gateway's
//!    transport key (read from finalized state) covers the domain tag, the
//!    gateway's account and the whole challenge;
//! 4. its nonce was not seen while it can still be fresh (no replay);
//! 5. the gateway is within its own budget for the window, and the total of
//!    all gateways is within the total cap.
//!
//! Only steps 4 and 5 charge anything. The total cap counts admitted challenges
//! only (GP3c): a refused challenge spends nothing shared. Unsigned challenges
//! are refused before any charge.
//!
//! The registry entry comes from the caller, read at finalized state (see
//! `gateway_registry`). A missing or unreadable entry is refused.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::endpoint_proof::Challenge;

/// Domain tag of the gateway's authentication signature. It differs from the
/// ownership-proof context, so one signature cannot be used as the other.
pub const CHALLENGE_AUTH_DOMAIN: &[u8] = b"openinfra/gateway-challenge-auth/v2\0";

/// Longest life a challenge may claim, in seconds (ADR-069 challenge framing).
pub const MAX_CHALLENGE_LIFETIME_SECS: u64 = 60;

/// A gateway's signature over one challenge: who signs, with which transport key, until when.
#[derive(Debug, Clone, Copy)]
pub struct SignedChallenge {
    pub gateway_account: [u8; 32],
    pub transport_key: [u8; 32],
    pub expires: u64,
    pub signature: [u8; 64],
}

/// How old a challenge's finalized block may be, in blocks, before it is refused.
/// Proposed value: 100 blocks (about 5 minutes at 3 s slots). Nonces are kept for
/// this long, so a replay after it is always refused as stale.
pub const DEFAULT_MAX_AGE_BLOCKS: u64 = 100;

/// How far ahead of this Agent's own head a challenge's finalized block may be
/// (GP3d). Honest nodes differ by a block or two, and the Agent's own lag margin
/// (ADR-044 `MaxFinalityLag`, default 20 blocks) is the largest lag it accepts,
/// so a gateway may be as far ahead as that margin.
pub const DEFAULT_FUTURE_SKEW_BLOCKS: u64 = 20;

/// A gateway's registry entry as read at a finalized block (ADR-044 Amendment 4).
/// The pallet keeps a record only while a gateway is registered and holds its
/// bond, so a record with a zero bond is treated as not bonded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayEntry {
    pub transport_key: [u8; 32],
    pub bond: u64,
}

/// What this Agent is, so a challenge can be checked against it (GP3c step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    pub genesis: [u8; 32],
    pub account: [u8; 32],
    pub address: String,
    pub leases: std::collections::HashSet<u64>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GateError {
    #[error("the challenge does not target this Agent")]
    NotForThisAgent,
    #[error("the challenge's finalized block is outside the freshness window")]
    Stale,
    #[error("the challenge's finalized block is at or below this Agent's startup head")]
    BeforeStartup,
    #[error("the gateway is not registered")]
    Unregistered,
    #[error("the challenge has expired")]
    Expired,
    #[error("the challenge claims a life longer than the maximum")]
    ExpiryTooFar,
    #[error("the gateway's signature does not verify")]
    BadSignature,
    #[error("the challenge nonce was seen while it is fresh")]
    Replay,
    #[error("the gateway is over its challenge budget for this window")]
    OverBudget,
    #[error("the total challenge cap for this window is reached")]
    OverTotal,
}

/// The bytes a gateway signs to authenticate a challenge.
pub fn auth_message(
    gateway_account: &[u8; 32],
    transport_key: &[u8; 32],
    expires: u64,
    challenge: &Challenge,
) -> Result<Vec<u8>, crate::endpoint_proof::ProofError> {
    let mut m = Vec::with_capacity(CHALLENGE_AUTH_DOMAIN.len() + 32 + 32 + 8 + 210);
    m.extend_from_slice(CHALLENGE_AUTH_DOMAIN);
    m.extend_from_slice(gateway_account);
    m.extend_from_slice(transport_key);
    m.extend_from_slice(&expires.to_be_bytes());
    m.extend_from_slice(&challenge.message()?);
    Ok(m)
}

/// Admits signed challenges for one Agent.
pub struct ChallengeGate {
    identity: AgentIdentity,
    per_gateway: u32,
    total: u32,
    max_age_blocks: u64,
    future_skew_blocks: u64,
    /// GP3e: the highest finalized head the gate has seen. Pruning and freshness
    /// use it, so a lower head reported later cannot drop nonces or make an
    /// older challenge look fresh.
    highest_head: u64,
    /// GP3e: challenges at or below this block are refused. It is the startup
    /// head plus the future skew, since a challenge admitted just before a restart
    /// can name a block that far ahead, and its nonce is gone after the restart.
    refuse_at_or_below: u64,
    window: Duration,
    budgets: HashMap<[u8; 32], (Instant, u32)>,
    total_start: Option<Instant>,
    total_count: u32,
    /// Nonce -> the finalized block of the challenge it came with.
    seen_nonces: HashMap<[u8; 32], u64>,
}

impl ChallengeGate {
    /// `startup_head` is the finalized head read at start-up. It is required, so
    /// the wiring cannot forget it: the nonces of the previous run are lost, and
    /// every challenge at or below `startup_head + DEFAULT_FUTURE_SKEW_BLOCKS` is
    /// refused until the head moves past it (GP3e).
    pub fn new(
        identity: AgentIdentity,
        startup_head: u64,
        per_gateway: u32,
        total: u32,
        max_age_blocks: u64,
        window: Duration,
    ) -> Self {
        Self {
            identity,
            per_gateway,
            total,
            max_age_blocks,
            future_skew_blocks: DEFAULT_FUTURE_SKEW_BLOCKS,
            window,
            budgets: HashMap::new(),
            total_start: None,
            total_count: 0,
            seen_nonces: HashMap::new(),
            highest_head: startup_head,
            refuse_at_or_below: startup_head.saturating_add(DEFAULT_FUTURE_SKEW_BLOCKS),
        }
    }

    /// Sets how far ahead of the Agent's head a challenge's block may be (GP3d).
    pub fn with_future_skew(mut self, blocks: u64) -> Self {
        self.future_skew_blocks = blocks;
        self
    }

    /// Whether this nonce was already admitted and is still inside the window. Read-only.
    pub fn has_seen(&self, nonce: &[u8; 32]) -> bool {
        self.seen_nonces.contains_key(nonce)
    }

    /// Sets the view one challenge is checked against: the host:port the lease publishes and the
    /// leases this Agent runs. The Agent publishes one address per lease, so the caller sets the
    /// view for the lease a challenge names while it holds the gate, and admits it there.
    pub fn set_lease_view(&mut self, address: &str, leases: std::collections::HashSet<u64>) {
        self.identity.address = address.to_string();
        self.identity.leases = leases;
    }

    /// Admits a challenge from `gateway_account`, signed by `signature`.
    ///
    /// `entry` is the gateway's registry entry at finalized state, or `None` when
    /// the read found nothing or failed. `head` is the finalized block number the
    /// caller read. Only an admitted challenge is charged to a budget.
    pub fn admit(
        &mut self,
        entry: Option<GatewayEntry>,
        signed: SignedChallenge,
        challenge: &Challenge,
        head: u64,
        wall_unix: u64,
        now: Instant,
    ) -> Result<(), GateError> {
        let gateway_account = &signed.gateway_account;
        // Step 1: the challenge must be for this Agent. Nothing is charged.
        let id = &self.identity;
        if challenge.genesis != id.genesis
            || challenge.account != id.account
            || challenge.address != id.address
            || !id.leases.contains(&challenge.lease)
        {
            return Err(GateError::NotForThisAgent);
        }

        // GP3e: the head used for every check is the highest seen, never lower.
        self.highest_head = self.highest_head.max(head);
        let head = self.highest_head;

        // Step 2: freshness. A challenge from the future or too old is refused,
        // and nonces older than the window can no longer matter, so they go.
        if challenge.finalized_block <= self.refuse_at_or_below {
            return Err(GateError::BeforeStartup);
        }
        if challenge.finalized_block > head.saturating_add(self.future_skew_blocks) {
            return Err(GateError::Stale);
        }
        if head.saturating_sub(challenge.finalized_block) > self.max_age_blocks {
            return Err(GateError::Stale);
        }
        let floor = head.saturating_sub(self.max_age_blocks);
        self.seen_nonces.retain(|_, block| *block >= floor);

        // Step 2b: the claimed life. The expiry is checked against the wall clock and
        // may be at most MAX_CHALLENGE_LIFETIME_SECS ahead.
        if signed.expires < wall_unix {
            return Err(GateError::Expired);
        }
        if signed.expires > wall_unix.saturating_add(MAX_CHALLENGE_LIFETIME_SECS) {
            return Err(GateError::ExpiryTooFar);
        }

        // Step 3: the registry entry and the signature. No charge yet.
        let entry = match entry {
            Some(e) if e.bond > 0 => e,
            _ => return Err(GateError::Unregistered),
        };
        let vk =
            VerifyingKey::from_bytes(&entry.transport_key).map_err(|_| GateError::BadSignature)?;
        // The transport key the signature names must be the one the registry holds.
        if signed.transport_key != entry.transport_key {
            return Err(GateError::BadSignature);
        }
        let msg = auth_message(
            gateway_account,
            &signed.transport_key,
            signed.expires,
            challenge,
        )
        .map_err(|_| GateError::BadSignature)?;
        vk.verify(&msg, &Signature::from_bytes(&signed.signature))
            .map_err(|_| GateError::BadSignature)?;

        // Step 4: replay.
        if self.seen_nonces.contains_key(&challenge.nonce) {
            return Err(GateError::Replay);
        }

        // Step 5: budgets. Only here does anything get charged.
        match self.total_start {
            Some(t) if now.duration_since(t) < self.window => {}
            _ => {
                self.total_start = Some(now);
                self.total_count = 0;
            }
        }
        if self.total_count >= self.total {
            return Err(GateError::OverTotal);
        }
        let entry_budget = self.budgets.entry(*gateway_account).or_insert((now, 0));
        if now.duration_since(entry_budget.0) >= self.window {
            *entry_budget = (now, 0);
        }
        if entry_budget.1 >= self.per_gateway {
            return Err(GateError::OverBudget);
        }
        entry_budget.1 += 1;
        self.total_count += 1;
        self.seen_nonces
            .insert(challenge.nonce, challenge.finalized_block);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn entry(gw: &([u8; 32], SigningKey)) -> Option<GatewayEntry> {
        Some(GatewayEntry {
            transport_key: gw.1.verifying_key().to_bytes(),
            bond: 100,
        })
    }

    fn challenge(nonce: u8) -> Challenge {
        Challenge {
            nonce: [nonce; 32],
            genesis: [1; 32],
            account: [2; 32],
            lease: 9,
            finalized_block: 100,
            finalized_block_hash: [3; 32],
            address: "8.8.8.8:443".into(),
        }
    }

    fn gateway(seed: u8) -> ([u8; 32], SigningKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        ([seed; 32], sk)
    }

    /// The lifetime every test challenge claims, and a wall clock that keeps it in range.
    const EXP: u64 = 1_800_000_000;
    const WALL: u64 = 1_799_999_990;

    fn sign(sk: &SigningKey, account: &[u8; 32], c: &Challenge) -> [u8; 64] {
        let tk = sk.verifying_key().to_bytes();
        sk.sign(&auth_message(account, &tk, EXP, c).unwrap())
            .to_bytes()
    }

    /// The signed form of a test gateway's `sig` over the challenge.
    fn signed(gw: &([u8; 32], SigningKey), sig: &[u8; 64]) -> SignedChallenge {
        SignedChallenge {
            gateway_account: gw.0,
            transport_key: gw.1.verifying_key().to_bytes(),
            expires: EXP,
            signature: *sig,
        }
    }

    fn identity() -> AgentIdentity {
        AgentIdentity {
            genesis: [1; 32],
            account: [2; 32],
            address: "8.8.8.8:443".into(),
            leases: [9u64].into_iter().collect(),
        }
    }

    fn gate(per_gateway: u32) -> ChallengeGate {
        ChallengeGate::new(
            identity(),
            0,
            per_gateway,
            1000,
            DEFAULT_MAX_AGE_BLOCKS,
            Duration::from_secs(60),
        )
    }

    #[test]
    fn a_registered_gateway_is_admitted() {
        let gw = gateway(5);
        let mut g = gate(10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 100, WALL, Instant::now()),
            Ok(())
        );
    }

    #[test]
    fn an_unregistered_account_is_refused() {
        let gw = gateway(5);
        let mut g = gate(10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        assert_eq!(
            g.admit(None, signed(&gw, &sig), &c, 100, WALL, Instant::now()),
            Err(GateError::Unregistered)
        );
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        let gw = gateway(5);
        let other = gateway(6);
        let mut g = gate(10);
        let c = challenge(1);
        let sig = sign(&other.1, &gw.0, &c);
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 100, WALL, Instant::now()),
            Err(GateError::BadSignature)
        );
    }

    #[test]
    fn a_signature_does_not_transfer_to_another_challenge() {
        let gw = gateway(5);
        let mut g = gate(10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        let other = challenge(2);
        assert_eq!(
            g.admit(
                entry(&gw),
                signed(&gw, &sig),
                &other,
                100,
                WALL,
                Instant::now()
            ),
            Err(GateError::BadSignature)
        );
    }

    #[test]
    fn a_replayed_nonce_is_refused_within_the_window() {
        let gw = gateway(5);
        let mut g = gate(10);
        let c = challenge(1);
        let sig = sign(&gw.1, &gw.0, &c);
        let t0 = Instant::now();
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 100, WALL, t0),
            Ok(())
        );
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 100, WALL, t0),
            Err(GateError::Replay)
        );
    }

    #[test]
    fn a_gateway_exhausts_only_its_own_budget() {
        let a = gateway(5);
        let b = gateway(6);
        let mut g = gate(2);
        let t0 = Instant::now();
        for n in 1..=2u8 {
            let c = challenge(n);
            assert_eq!(
                g.admit(
                    entry(&a),
                    signed(&a, &sign(&a.1, &a.0, &c)),
                    &c,
                    100,
                    WALL,
                    t0
                ),
                Ok(())
            );
        }
        let c3 = challenge(3);
        assert_eq!(
            g.admit(
                entry(&a),
                signed(&a, &sign(&a.1, &a.0, &c3)),
                &c3,
                100,
                WALL,
                t0
            ),
            Err(GateError::OverBudget)
        );
        // The other registered gateway is not affected.
        let cb = challenge(4);
        assert_eq!(
            g.admit(
                entry(&b),
                signed(&b, &sign(&b.1, &b.0, &cb)),
                &cb,
                100,
                WALL,
                t0
            ),
            Ok(())
        );
    }

    #[test]
    fn the_budget_renews_after_the_window() {
        let a = gateway(5);
        let mut g = gate(1);
        let t0 = Instant::now();
        let c1 = challenge(1);
        assert_eq!(
            g.admit(
                entry(&a),
                signed(&a, &sign(&a.1, &a.0, &c1)),
                &c1,
                100,
                WALL,
                t0
            ),
            Ok(())
        );
        let c2 = challenge(2);
        let later = t0 + Duration::from_secs(61);
        assert_eq!(
            g.admit(
                entry(&a),
                signed(&a, &sign(&a.1, &a.0, &c2)),
                &c2,
                100,
                WALL,
                later
            ),
            Ok(())
        );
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
        let expires = v["expires"].as_u64().unwrap();
        let tk = vk.to_bytes();
        assert_eq!(
            auth_message(&account, &tk, expires, &c).unwrap(),
            hexvec(&s("message"))
        );
        let sig: [u8; 64] = hexvec(&s("signature")).try_into().unwrap();
        vk.verify_strict(
            &auth_message(&account, &tk, expires, &c).unwrap(),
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
        let expires = v["expires"].as_u64().unwrap();
        let tk = sk.verifying_key().to_bytes();
        let sig = sk.sign(&auth_message(&account, &tk, expires, &c).unwrap());
        assert_eq!(sig.to_bytes().to_vec(), hexvec(&s("signature")));
    }

    #[test]
    fn a_gateway_that_left_the_registry_is_refused() {
        let gw = gateway(5);
        let mut g = gate(10);
        let t0 = Instant::now();
        let c = challenge(1);
        assert_eq!(
            g.admit(
                entry(&gw),
                signed(&gw, &sign(&gw.1, &gw.0, &c)),
                &c,
                100,
                WALL,
                t0
            ),
            Ok(())
        );
        let c2 = challenge(2);
        assert_eq!(
            g.admit(
                None,
                signed(&gw, &sign(&gw.1, &gw.0, &c2)),
                &c2,
                100,
                WALL,
                t0
            ),
            Err(GateError::Unregistered)
        );
    }

    #[test]
    fn an_unbonded_record_is_refused() {
        let gw = gateway(5);
        let mut g = gate(10);
        let c = challenge(1);
        let unbonded = Some(GatewayEntry {
            transport_key: gw.1.verifying_key().to_bytes(),
            bond: 0,
        });
        assert_eq!(
            g.admit(
                unbonded,
                signed(&gw, &sign(&gw.1, &gw.0, &c)),
                &c,
                100,
                WALL,
                Instant::now()
            ),
            Err(GateError::Unregistered)
        );
    }

    /// GP3c: a challenge made for another Agent, replayed here, costs nothing.
    #[test]
    fn a_replayed_challenge_for_another_agent_costs_nothing() {
        let gw = gateway(5);
        let mut victim = ChallengeGate::new(
            AgentIdentity {
                address: "1.1.1.1:443".into(),
                ..identity()
            },
            0,
            1,
            1000,
            DEFAULT_MAX_AGE_BLOCKS,
            Duration::from_secs(60),
        );
        let t0 = Instant::now();
        // The gateway's challenge, made for the other Agent at 8.8.8.8:443.
        let for_other = challenge(1);
        let sig = sign(&gw.1, &gw.0, &for_other);
        for _ in 0..50 {
            assert_eq!(
                victim.admit(entry(&gw), signed(&gw, &sig), &for_other, 100, WALL, t0),
                Err(GateError::NotForThisAgent)
            );
        }
        // The budget is untouched: a challenge for this Agent is still admitted.
        let mine = Challenge {
            address: "1.1.1.1:443".into(),
            ..challenge(2)
        };
        let sig_mine = sign(&gw.1, &gw.0, &mine);
        assert_eq!(
            victim.admit(entry(&gw), signed(&gw, &sig_mine), &mine, 100, WALL, t0),
            Ok(())
        );
    }

    #[test]
    fn a_challenge_for_another_lease_or_genesis_is_refused_before_charging() {
        let gw = gateway(5);
        let mut g = gate(1);
        let t0 = Instant::now();
        let other_lease = Challenge {
            lease: 77,
            ..challenge(3)
        };
        assert_eq!(
            g.admit(
                entry(&gw),
                signed(&gw, &sign(&gw.1, &gw.0, &other_lease)),
                &other_lease,
                10,
                WALL,
                t0
            ),
            Err(GateError::NotForThisAgent)
        );
        let other_genesis = Challenge {
            genesis: [9; 32],
            ..challenge(4)
        };
        assert_eq!(
            g.admit(
                entry(&gw),
                signed(&gw, &sign(&gw.1, &gw.0, &other_genesis)),
                &other_genesis,
                10,
                WALL,
                t0
            ),
            Err(GateError::NotForThisAgent)
        );
        let c = challenge(5);
        assert_eq!(
            g.admit(
                entry(&gw),
                signed(&gw, &sign(&gw.1, &gw.0, &c)),
                &c,
                100,
                WALL,
                t0
            ),
            Ok(())
        );
    }

    /// GP3d: a gateway a few blocks ahead is accepted, up to the skew allowance.
    #[test]
    fn a_gateway_a_few_blocks_ahead_is_accepted_within_the_skew() {
        let gw = gateway(5);
        let mut g = gate(10);
        let t0 = Instant::now();
        let ahead = Challenge {
            finalized_block: 100 + DEFAULT_FUTURE_SKEW_BLOCKS,
            ..challenge(8)
        };
        let sig = sign(&gw.1, &gw.0, &ahead);
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &ahead, 100, WALL, t0),
            Ok(())
        );
        let beyond = Challenge {
            finalized_block: 100 + DEFAULT_FUTURE_SKEW_BLOCKS + 1,
            ..challenge(9)
        };
        let sig2 = sign(&gw.1, &gw.0, &beyond);
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig2), &beyond, 100, WALL, t0),
            Err(GateError::Stale)
        );
    }

    #[test]
    fn a_stale_or_future_challenge_is_refused() {
        let gw = gateway(5);
        let mut g = gate(10);
        let t0 = Instant::now();
        let c = challenge(6); // finalized block 10
        let sig = sign(&gw.1, &gw.0, &c);
        assert_eq!(
            g.admit(
                entry(&gw),
                signed(&gw, &sig),
                &c,
                100 + DEFAULT_MAX_AGE_BLOCKS + 1,
                WALL,
                t0
            ),
            Err(GateError::Stale)
        );
        let far_future = Challenge {
            finalized_block: 100 + DEFAULT_FUTURE_SKEW_BLOCKS + 5,
            ..challenge(10)
        };
        let sig_f = sign(&gw.1, &gw.0, &far_future);
        // A fresh gate: the highest head seen is only 10 here.
        let mut fresh = gate(10);
        assert_eq!(
            fresh.admit(entry(&gw), signed(&gw, &sig_f), &far_future, 100, WALL, t0),
            Err(GateError::Stale)
        );
    }

    /// Nonces are kept while a challenge can still be fresh: a replay within the
    /// window is refused as a replay, and after it as stale.
    #[test]
    fn a_replay_is_refused_while_fresh_and_stale_after() {
        let gw = gateway(5);
        let mut g = gate(10);
        let t0 = Instant::now();
        let c = challenge(7);
        let sig = sign(&gw.1, &gw.0, &c);
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 100, WALL, t0),
            Ok(())
        );
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 50, WALL, t0),
            Err(GateError::Replay)
        );
        assert_eq!(
            g.admit(
                entry(&gw),
                signed(&gw, &sig),
                &c,
                100 + DEFAULT_MAX_AGE_BLOCKS + 1,
                WALL,
                t0
            ),
            Err(GateError::Stale)
        );
    }

    /// The total cap counts only admitted challenges. Refused ones spend nothing.
    #[test]
    fn the_total_cap_counts_only_admitted_challenges() {
        let a = gateway(5);
        let mut g = ChallengeGate::new(
            identity(),
            0,
            10,
            2,
            DEFAULT_MAX_AGE_BLOCKS,
            Duration::from_secs(60),
        );
        let t0 = Instant::now();
        for n in 10..20u8 {
            let c = challenge(n);
            assert_eq!(
                g.admit(None, signed(&a, &sign(&a.1, &a.0, &c)), &c, 100, WALL, t0),
                Err(GateError::Unregistered)
            );
        }
        for n in 1..=2u8 {
            let c = challenge(n);
            assert_eq!(
                g.admit(
                    entry(&a),
                    signed(&a, &sign(&a.1, &a.0, &c)),
                    &c,
                    100,
                    WALL,
                    t0
                ),
                Ok(())
            );
        }
        let c3 = challenge(3);
        assert_eq!(
            g.admit(
                entry(&a),
                signed(&a, &sign(&a.1, &a.0, &c3)),
                &c3,
                100,
                WALL,
                t0
            ),
            Err(GateError::OverTotal)
        );
    }

    /// GP3e: a head reported lower than one already seen cannot drop a nonce
    /// that is still fresh, so the replay is refused.
    #[test]
    fn a_lower_reported_head_cannot_drop_a_nonce() {
        let gw = gateway(5);
        let mut g = gate(10);
        let t0 = Instant::now();
        let c = Challenge {
            finalized_block: 40,
            ..challenge(11)
        };
        let sig = sign(&gw.1, &gw.0, &c);
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 50, WALL, t0),
            Ok(())
        );
        // A stale read reports head 10. The nonce must still be remembered.
        assert_eq!(
            g.admit(entry(&gw), signed(&gw, &sig), &c, 100, WALL, t0),
            Err(GateError::Replay)
        );
    }

    /// GP3e: a challenge admitted just before a restart, at a block up to the
    /// skew ahead of the head, is refused after the restart, since its nonce is
    /// gone. A challenge past the refusal line is admitted as usual.
    #[test]
    fn an_admitted_challenge_ahead_is_refused_after_a_restart() {
        let gw = gateway(5);
        let t0 = Instant::now();
        let ahead = Challenge {
            finalized_block: 60,
            ..challenge(21)
        };
        let sig = sign(&gw.1, &gw.0, &ahead);
        let mut before = gate(10);
        assert_eq!(
            before.admit(entry(&gw), signed(&gw, &sig), &ahead, 50, WALL, t0),
            Ok(())
        );

        // Restart at head 50: a new gate, with no nonces.
        let mut after = ChallengeGate::new(
            identity(),
            50,
            10,
            1000,
            DEFAULT_MAX_AGE_BLOCKS,
            Duration::from_secs(60),
        );
        assert_eq!(
            after.admit(entry(&gw), signed(&gw, &sig), &ahead, 50, WALL, t0),
            Err(GateError::BeforeStartup),
            "the replay after a restart must be refused"
        );
        let past = Challenge {
            finalized_block: 50 + DEFAULT_FUTURE_SKEW_BLOCKS + 1,
            ..challenge(22)
        };
        let sig_p = sign(&gw.1, &gw.0, &past);
        assert_eq!(
            after.admit(entry(&gw), signed(&gw, &sig_p), &past, 60, WALL, t0),
            Ok(())
        );
    }
}
