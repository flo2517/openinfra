//! The tenant-signed snapshot order (ADR-057 §4.1). Only the tenant's composite
//! key can request a snapshot. The Agent verifies the order before it reads the
//! volume, and refuses a sequence number it has already used (replay).
//!
//! The byte encoding of the order is not fixed by ADR-057. This module defines
//! it as `ORDER_DOMAIN ‖ snapshot_id ‖ sequence (u64 LE) ‖ consistency (u8)`,
//! signed with the composite key under `ORDER_CONTEXT`. That choice needs the
//! owner's or coordinator's review before the Control Plane or the tenant
//! client relies on it.

use std::collections::HashMap;

use agent_core::composite::{self, ParamSet};
use thiserror::Error;

pub const ORDER_DOMAIN: &[u8] = b"openinfra-snapshot-order-v1\0";
pub const ORDER_CONTEXT: &str = "openinfra-snapshot-order-v1";
/// The archive is taken from the running volume (ADR-057 §6 default).
pub const CONSISTENCY_CRASH: u8 = 1;
/// Pauses the workload for the pass. Not implemented (ADR-057 §9 stage 3).
pub const CONSISTENCY_QUIESCED: u8 = 2;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OrderError {
    #[error("order is not signed by the lease's tenant key")]
    WrongTenant,
    #[error("order signature is invalid")]
    BadSignature,
    #[error("order sequence {got} is not above the last used sequence {last}")]
    Replay { got: u64, last: u64 },
    #[error("unknown consistency mode {0}")]
    UnknownConsistency(u8),
    #[error("malformed tenant public key")]
    MalformedKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotOrder {
    pub snapshot_id: [u8; 32],
    pub sequence: u64,
    pub consistency: u8,
    pub tenant_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SnapshotOrder {
    /// The exact bytes the tenant signs.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(ORDER_DOMAIN.len() + 32 + 8 + 1);
        m.extend_from_slice(ORDER_DOMAIN);
        m.extend_from_slice(&self.snapshot_id);
        m.extend_from_slice(&self.sequence.to_le_bytes());
        m.push(self.consistency);
        m
    }
}

/// Checks an order against the tenant key of its lease. Returns the verified
/// order's sequence number. Does not record it; see [`ReplayLedger`].
pub fn verify_order(order: &SnapshotOrder, lease_tenant_key: &[u8]) -> Result<(), OrderError> {
    ParamSet::of_public_key(lease_tenant_key).map_err(|_| OrderError::MalformedKey)?;
    if order.tenant_public_key != lease_tenant_key {
        return Err(OrderError::WrongTenant);
    }
    if order.consistency != CONSISTENCY_CRASH && order.consistency != CONSISTENCY_QUIESCED {
        return Err(OrderError::UnknownConsistency(order.consistency));
    }
    composite::verify(
        lease_tenant_key,
        ORDER_CONTEXT,
        &order.signed_message(),
        &order.signature,
    )
    .map_err(|_| OrderError::BadSignature)
}

/// Remembers the highest sequence used per snapshot ID. The in-memory form here
/// is for tests and the first slice; the Agent must persist it before a pass
/// starts, or a restart could accept an old order again.
pub trait ReplayLedger {
    fn last_sequence(&self, snapshot_id: &[u8; 32]) -> Option<u64>;
    fn record(&mut self, snapshot_id: [u8; 32], sequence: u64);
}

#[derive(Default)]
pub struct MemoryLedger {
    last: HashMap<[u8; 32], u64>,
}

impl ReplayLedger for MemoryLedger {
    fn last_sequence(&self, snapshot_id: &[u8; 32]) -> Option<u64> {
        self.last.get(snapshot_id).copied()
    }
    fn record(&mut self, snapshot_id: [u8; 32], sequence: u64) {
        self.last.insert(snapshot_id, sequence);
    }
}

/// Refuses a sequence that is not above the last one used for this snapshot ID.
pub fn check_replay(ledger: &dyn ReplayLedger, order: &SnapshotOrder) -> Result<(), OrderError> {
    match ledger.last_sequence(&order.snapshot_id) {
        Some(last) if order.sequence <= last => Err(OrderError::Replay {
            got: order.sequence,
            last,
        }),
        _ => Ok(()),
    }
}
