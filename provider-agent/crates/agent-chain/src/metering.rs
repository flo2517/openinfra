//! The metering statement as the Agent signs it (ADR-029 §6) and as
//! `pallet-escrow` takes it.
//!
//! The signature covers, in this order:
//!
//! ```text
//! "openinfra-metering-v3\0"
//!   ++ genesis_hash  (32 bytes)
//!   ++ be_u32(len(workload_id)) ++ workload_id
//!   ++ be_u32(len(lease_id)) ++ lease_id
//!   ++ be_u64(sequence) ++ be_u64(period_start) ++ be_u64(period_end)
//!   ++ be_u32(metering_schema_version)
//!   ++ be_u64(cpu_core_seconds) ++ be_u64(ram_mb_seconds)
//!   ++ be_u64(storage_gb_seconds) ++ be_u64(network_egress_mb)
//!   ++ be_u64(network_ingress_mb) ++ be_u64(gpu_seconds)
//!   ++ u8(final_statement)  (0 or 1)
//! ```
//!
//! `genesis_hash` is the genesis block hash of the lease's chain: a statement
//! holds on that chain only (Amendment 3).
//!
//! The six counters are totals since the lease began (Amendment 1).
//! `control-plane/internal/metering` verifies the same bytes, and
//! `sdk/vectors/metering-statement.json` pins them.

use agent_core::local_state::UsageTotals;

use crate::codec;
use crate::payout::ESCROW_PALLET_INDEX;

/// The schema version this build signs.
pub const METERING_SCHEMA_VERSION: u32 = 1;
/// The longest period one statement covers.
pub const MAX_METERING_PERIOD_SECONDS: u64 = 3600;
/// `complete_and_payout`'s call index in `pallet-escrow`.
pub const COMPLETE_AND_PAYOUT_CALL_INDEX: u8 = 1;
/// `stream_settle`'s call index in `pallet-escrow`.
pub const STREAM_SETTLE_CALL_INDEX: u8 = 8;

const DOMAIN: &[u8] = b"openinfra-metering-v3\0";

/// The fields of one statement, before its signature.
#[derive(Debug, Clone, Copy)]
pub struct Statement<'a> {
    /// The genesis block hash of the chain the lease is on.
    pub genesis_hash: &'a [u8; 32],
    pub workload_id: &'a str,
    pub lease_id: &'a str,
    pub sequence: u64,
    pub period_start: u64,
    pub period_end: u64,
    pub schema_version: u32,
    pub totals: UsageTotals,
    pub final_statement: bool,
}

impl Statement<'_> {
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut signed = DOMAIN.to_vec();
        signed.extend_from_slice(self.genesis_hash);
        for text in [self.workload_id, self.lease_id] {
            signed.extend_from_slice(&(text.len() as u32).to_be_bytes());
            signed.extend_from_slice(text.as_bytes());
        }
        for value in [self.sequence, self.period_start, self.period_end] {
            signed.extend_from_slice(&value.to_be_bytes());
        }
        signed.extend_from_slice(&self.schema_version.to_be_bytes());
        for value in self.counters() {
            signed.extend_from_slice(&value.to_be_bytes());
        }
        signed.push(u8::from(self.final_statement));
        signed
    }

    fn counters(&self) -> [u64; 6] {
        let totals = self.totals;
        [
            totals.cpu_core_seconds,
            totals.ram_mb_seconds,
            totals.storage_gb_seconds,
            totals.network_egress_mb,
            totals.network_ingress_mb,
            totals.gpu_seconds,
        ]
    }

    /// The `complete_and_payout` call carrying this statement.
    pub fn complete_and_payout_call(&self, lease_id: u64, signature: &[u8; 64]) -> Vec<u8> {
        self.settlement_call(COMPLETE_AND_PAYOUT_CALL_INDEX, lease_id, signature)
    }

    /// The `stream_settle` call carrying this statement.
    pub fn stream_settle_call(&self, lease_id: u64, signature: &[u8; 64]) -> Vec<u8> {
        self.settlement_call(STREAM_SETTLE_CALL_INDEX, lease_id, signature)
    }

    /// Both settlement calls take the lease id and the statement.
    fn settlement_call(&self, call_index: u8, lease_id: u64, signature: &[u8; 64]) -> Vec<u8> {
        let mut call = vec![ESCROW_PALLET_INDEX, call_index];
        call.extend_from_slice(&lease_id.to_le_bytes());
        call.extend_from_slice(&codec::compact_encode(self.workload_id.len() as u64));
        call.extend_from_slice(self.workload_id.as_bytes());
        for value in [lease_id, self.sequence, self.period_start, self.period_end] {
            call.extend_from_slice(&value.to_le_bytes());
        }
        // The chain carries the schema version as u16.
        call.extend_from_slice(&(self.schema_version as u16).to_le_bytes());
        for value in self.counters() {
            call.extend_from_slice(&value.to_le_bytes());
        }
        call.push(u8::from(self.final_statement));
        call.extend_from_slice(signature);
        call
    }
}
