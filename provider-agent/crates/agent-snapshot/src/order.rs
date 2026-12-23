//! The tenant-signed snapshot order (ADR-057 §4.1). Only the tenant's composite
//! key can request a snapshot. The signature binds the order to one chain, one
//! provider, one lease and one volume, and to the sealed DEK wrapper, so a relay
//! cannot move the order to another target or attach its own key. The Agent
//! refuses an expired order and a sequence it has already used for the lease.
//!
//! The byte encoding is not fixed by ADR-057. This module defines it as
//! `ORDER_DOMAIN ‖ chain_genesis ‖ provider_id ‖ lease_id (u64 LE) ‖ volume_id ‖
//! snapshot_id ‖ sequence (u64 LE) ‖ consistency (u8) ‖ expires_at_block (u64 LE)
//! ‖ SHA-256(dek_wrapper)`, signed with the composite key under `ORDER_CONTEXT`.
//! The field set is a design choice for the owner or coordinator to review.

use agent_core::composite::{self, ParamSet};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::ledger::ReplayLedger;

pub const ORDER_DOMAIN: &[u8] = b"openinfra-snapshot-order-v2\0";
pub const ORDER_CONTEXT: &str = "openinfra-snapshot-order-v2";
/// The archive is taken from the running volume (ADR-057 §6 default).
pub const CONSISTENCY_CRASH: u8 = 1;
/// Pauses the workload for the pass. Not implemented (ADR-057 §9 stage 3).
pub const CONSISTENCY_QUIESCED: u8 = 2;
/// The chain's block time: Aura's slot duration, twice the 1500 ms minimum
/// period (blockchain/runtime, `SlotDuration = MinimumPeriodTimesTwo`).
pub const BLOCK_TIME_SECS: u64 = 3;
/// The longest an order may stay valid after the Agent sees it: 12 hours at
/// the block time above. A design choice for the owner's review.
pub const MAX_ORDER_LIFETIME_BLOCKS: u64 = 12 * 3600 / BLOCK_TIME_SECS;
/// The label of the DEK wrapper (security review O3): its own domain, bound to
/// the chain, lease, volume and snapshot, so no other envelope opens as one.
pub const DEK_WRAP_DOMAIN: &[u8] = b"openinfra-snapshot-dek-wrap-v1\0";

/// The HPKE info of an order's DEK wrapper.
pub fn dek_wrap_info(
    chain_genesis: &[u8; 32],
    lease_id: u64,
    volume_id: &[u8; 32],
    snapshot_id: &[u8; 32],
) -> Vec<u8> {
    let mut info = Vec::with_capacity(DEK_WRAP_DOMAIN.len() + 32 * 3 + 8);
    info.extend_from_slice(DEK_WRAP_DOMAIN);
    info.extend_from_slice(chain_genesis);
    info.extend_from_slice(&lease_id.to_le_bytes());
    info.extend_from_slice(volume_id);
    info.extend_from_slice(snapshot_id);
    info
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OrderError {
    #[error("order bytes are malformed")]
    Malformed,
    #[error("order is not signed by the lease's tenant key")]
    WrongTenant,
    #[error("order names another chain, provider, lease or volume")]
    WrongTarget,
    #[error("order expired at block {expires_at}, now {now}")]
    Expired { expires_at: u64, now: u64 },
    #[error("order is valid for more than {MAX_ORDER_LIFETIME_BLOCKS} blocks from now")]
    ExpiryTooFar,
    #[error("order signature is invalid")]
    BadSignature,
    #[error("order sequence {got} is not above the last used sequence {last} for this lease")]
    Replay { got: u64, last: u64 },
    #[error("ledger: {0}")]
    Ledger(String),
    #[error("unknown consistency mode {0}")]
    UnknownConsistency(u8),
    #[error("malformed tenant public key")]
    MalformedKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotOrder {
    pub chain_genesis: [u8; 32],
    pub provider_id: [u8; 32],
    pub lease_id: u64,
    pub volume_id: [u8; 32],
    pub snapshot_id: [u8; 32],
    pub sequence: u64,
    pub consistency: u8,
    pub expires_at_block: u64,
    /// The snapshot DEK, sealed to this provider. Bound by hash.
    pub dek_wrapper: Vec<u8>,
    pub tenant_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Caps on the order's variable fields. A longer field is refused, not truncated.
pub const MAX_DEK_WRAPPER: usize = 4096;
pub const MAX_TENANT_KEY: usize = 2048;
pub const MAX_SIGNATURE: usize = 4096;

/// The order's wire layout (the bytes the mailbox envelope seals): fixed fields in
/// order, then each variable field as a u32 little-endian length and its bytes.
/// Decoding refuses a short input, a field over its cap, and trailing bytes.
pub fn encode(order: &SnapshotOrder) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&order.chain_genesis);
    out.extend_from_slice(&order.provider_id);
    out.extend_from_slice(&order.lease_id.to_le_bytes());
    out.extend_from_slice(&order.volume_id);
    out.extend_from_slice(&order.snapshot_id);
    out.extend_from_slice(&order.sequence.to_le_bytes());
    out.push(order.consistency);
    out.extend_from_slice(&order.expires_at_block.to_le_bytes());
    for field in [
        &order.dek_wrapper,
        &order.tenant_public_key,
        &order.signature,
    ] {
        out.extend_from_slice(&(field.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// Parses the wire layout of [`encode`]. Any violation is a decode error.
pub fn decode(bytes: &[u8]) -> Result<SnapshotOrder, OrderError> {
    let mut at = 0usize;
    let take = |n: usize, at: &mut usize| -> Result<&[u8], OrderError> {
        let end = at.checked_add(n).ok_or(OrderError::Malformed)?;
        let slice = bytes.get(*at..end).ok_or(OrderError::Malformed)?;
        *at = end;
        Ok(slice)
    };
    let arr32 = |b: &[u8]| -> [u8; 32] { b.try_into().expect("32 bytes") };
    let u64_of = |b: &[u8]| -> u64 { u64::from_le_bytes(b.try_into().expect("8 bytes")) };
    let chain_genesis = arr32(take(32, &mut at)?);
    let provider_id = arr32(take(32, &mut at)?);
    let lease_id = u64_of(take(8, &mut at)?);
    let volume_id = arr32(take(32, &mut at)?);
    let snapshot_id = arr32(take(32, &mut at)?);
    let sequence = u64_of(take(8, &mut at)?);
    let consistency = take(1, &mut at)?[0];
    let expires_at_block = u64_of(take(8, &mut at)?);
    let mut var = |cap: usize| -> Result<Vec<u8>, OrderError> {
        let len = u32::from_le_bytes(take(4, &mut at)?.try_into().expect("4 bytes")) as usize;
        if len > cap {
            return Err(OrderError::Malformed);
        }
        Ok(take(len, &mut at)?.to_vec())
    };
    let dek_wrapper = var(MAX_DEK_WRAPPER)?;
    let tenant_public_key = var(MAX_TENANT_KEY)?;
    let signature = var(MAX_SIGNATURE)?;
    if at != bytes.len() {
        return Err(OrderError::Malformed);
    }
    Ok(SnapshotOrder {
        chain_genesis,
        provider_id,
        lease_id,
        volume_id,
        snapshot_id,
        sequence,
        consistency,
        expires_at_block,
        dek_wrapper,
        tenant_public_key,
        signature,
    })
}

impl SnapshotOrder {
    /// The exact bytes the tenant signs.
    pub fn signed_message(&self) -> Vec<u8> {
        let wrapper_hash: [u8; 32] = Sha256::digest(&self.dek_wrapper).into();
        let mut m = Vec::with_capacity(ORDER_DOMAIN.len() + 32 * 5 + 8 * 3 + 1 + 32);
        m.extend_from_slice(ORDER_DOMAIN);
        m.extend_from_slice(&self.chain_genesis);
        m.extend_from_slice(&self.provider_id);
        m.extend_from_slice(&self.lease_id.to_le_bytes());
        m.extend_from_slice(&self.volume_id);
        m.extend_from_slice(&self.snapshot_id);
        m.extend_from_slice(&self.sequence.to_le_bytes());
        m.push(self.consistency);
        m.extend_from_slice(&self.expires_at_block.to_le_bytes());
        m.extend_from_slice(&wrapper_hash);
        m
    }
}

/// What the Agent knows independently of the order: its own chain and provider,
/// the lease and volume this pass is for, the lease's tenant key, and the
/// finalized block height it observes now.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    pub chain_genesis: [u8; 32],
    pub provider_id: [u8; 32],
    pub lease_id: u64,
    pub volume_id: [u8; 32],
    pub lease_tenant_key: &'a [u8],
    pub now_block: u64,
}

/// Checks an order against what the Agent expects. Does not record the sequence;
/// see [`ReplayLedger`].
pub fn verify_order(order: &SnapshotOrder, exp: &Expected<'_>) -> Result<(), OrderError> {
    ParamSet::of_public_key(exp.lease_tenant_key).map_err(|_| OrderError::MalformedKey)?;
    if order.tenant_public_key != exp.lease_tenant_key {
        return Err(OrderError::WrongTenant);
    }
    if order.chain_genesis != exp.chain_genesis
        || order.provider_id != exp.provider_id
        || order.lease_id != exp.lease_id
        || order.volume_id != exp.volume_id
    {
        return Err(OrderError::WrongTarget);
    }
    if order.consistency != CONSISTENCY_CRASH && order.consistency != CONSISTENCY_QUIESCED {
        return Err(OrderError::UnknownConsistency(order.consistency));
    }
    if order.expires_at_block < exp.now_block {
        return Err(OrderError::Expired {
            expires_at: order.expires_at_block,
            now: exp.now_block,
        });
    }
    if order.expires_at_block > exp.now_block.saturating_add(MAX_ORDER_LIFETIME_BLOCKS) {
        return Err(OrderError::ExpiryTooFar);
    }
    composite::verify(
        exp.lease_tenant_key,
        ORDER_CONTEXT,
        &order.signed_message(),
        &order.signature,
    )
    .map_err(|_| OrderError::BadSignature)
}

/// Whether the order is validly signed by `tenant_key` under ORDER_CONTEXT. Used by the reader
/// alone: an expired order is "dead" (SO3) only when its signature verifies.
pub fn signature_is_valid(order: &SnapshotOrder, tenant_key: &[u8]) -> bool {
    order.tenant_public_key == tenant_key
        && composite::verify(
            tenant_key,
            ORDER_CONTEXT,
            &order.signed_message(),
            &order.signature,
        )
        .is_ok()
}

/// Refuses a sequence that is not above the last one used for this lease. The
/// sequence is strictly increasing per lease, whatever the snapshot ID.
pub fn check_replay(ledger: &dyn ReplayLedger, order: &SnapshotOrder) -> Result<(), OrderError> {
    match ledger.last_sequence(order.lease_id) {
        Some(last) if order.sequence <= last => Err(OrderError::Replay {
            got: order.sequence,
            last,
        }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    fn sample() -> SnapshotOrder {
        SnapshotOrder {
            chain_genesis: [1; 32],
            provider_id: [2; 32],
            lease_id: 7,
            volume_id: [4; 32],
            snapshot_id: [9; 32],
            sequence: 3,
            consistency: CONSISTENCY_CRASH,
            expires_at_block: 1_010,
            dek_wrapper: vec![5; 16],
            tenant_public_key: vec![6; 1984],
            signature: vec![7; 100],
        }
    }

    #[test]
    fn an_order_round_trips_through_its_wire_layout() {
        let o = sample();
        assert_eq!(decode(&encode(&o)).unwrap(), o);
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut bytes = encode(&sample());
        bytes.push(0);
        assert_eq!(decode(&bytes), Err(OrderError::Malformed));
    }

    #[test]
    fn a_truncated_order_is_refused() {
        let bytes = encode(&sample());
        assert_eq!(
            decode(&bytes[..bytes.len() - 1]),
            Err(OrderError::Malformed)
        );
        assert_eq!(decode(&[]), Err(OrderError::Malformed));
    }

    #[test]
    fn a_field_over_its_cap_is_refused() {
        let mut o = sample();
        o.dek_wrapper = vec![0; MAX_DEK_WRAPPER + 1];
        assert_eq!(decode(&encode(&o)), Err(OrderError::Malformed));
    }
}

#[cfg(test)]
mod shared_vector_tests {
    //! The Go client (control-plane/pkg/tenantsnapshot/order.go) writes the
    //! shared vector; these tests hold the Rust reader to the same bytes.
    use super::*;

    fn field<'a>(text: &'a str, name: &str) -> &'a str {
        let key = format!("\"{name}\": \"");
        let at = text.find(&key).expect("field") + key.len();
        let end = text[at..].find('"').expect("end") + at;
        &text[at..end]
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().expect("32 bytes")
    }

    #[test]
    fn the_layout_matches_the_shared_order_vector() {
        let text = include_str!("../../../../sdk/vectors/snapshot-order-layout.json");
        let order = SnapshotOrder {
            chain_genesis: arr32(field(text, "genesis")),
            provider_id: arr32(field(text, "provider")),
            lease_id: field(text, "lease_id").parse().expect("lease"),
            volume_id: arr32(field(text, "volume_id")),
            snapshot_id: arr32(field(text, "snapshot_id")),
            sequence: field(text, "sequence").parse().expect("sequence"),
            consistency: field(text, "consistency").parse().expect("consistency"),
            expires_at_block: field(text, "expires_at_block").parse().expect("expiry"),
            dek_wrapper: unhex(field(text, "dek_wrapper")),
            tenant_public_key: unhex(field(text, "tenant_public_key")),
            signature: unhex(field(text, "signature")),
        };
        assert_eq!(hex(&encode(&order)), field(text, "encoded_hex"));
        assert_eq!(
            hex(&order.signed_message()),
            field(text, "signed_message_hex")
        );
        assert_eq!(
            hex(&dek_wrap_info(
                &order.chain_genesis,
                order.lease_id,
                &order.volume_id,
                &order.snapshot_id
            )),
            field(text, "dek_wrap_info_hex")
        );
        assert_eq!(
            hex(&crate::envelope::info(
                &order.chain_genesis,
                order.lease_id,
                order.sequence
            )),
            field(text, "mailbox_info_hex")
        );
        // The vector's decoded order is the one the reader would accept.
        assert_eq!(decode(&unhex(field(text, "encoded_hex"))).unwrap(), order);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
