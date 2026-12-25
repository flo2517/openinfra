//! Per-invocation metering and limits for reserved-lease serverless functions
//! (ADR-061 Stage 1, §6 billing and §7 limits). Pure accounting: no container
//! is started and no chain state is written here.
//!
//! A period summary is hashed for the chain commitment (ADR-061 §4, §6). Only
//! the hash goes on chain, never the invocation records (`AGENTS.md`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sha2::{Digest as _, Sha256};

/// ADR-061 Q3: default 30 s, hard cap 300 s. The hard cap is enforced here.
pub const MAX_DURATION_MS: u64 = 300_000;
/// ADR-061 Q4: 512 MiB per invocation for slice 1.
pub const MAX_MEMORY_MB: u32 = 512;
/// ADR-061 Q5: at most 4 concurrent invocations per function per Agent.
pub const PER_FUNCTION_CONCURRENCY: usize = 4;
/// ADR-061 Q5: at most 16 concurrent invocations per tenant across its Agents.
pub const PER_TENANT_CONCURRENCY: usize = 16;

/// Domain prefix of the period-summary hash.
pub const SUMMARY_DOMAIN: &[u8] = b"openinfra-invocation-summary-v1\0";

/// One completed invocation, as the Agent measured it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvocationRecord {
    pub lease_id: u64,
    pub nonce: [u8; 16],
    pub duration_ms: u64,
    pub memory_mb: u32,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MeterError {
    #[error("duration {0} ms exceeds the {MAX_DURATION_MS} ms cap")]
    DurationTooLong(u64),
    #[error("memory {0} MB exceeds the {MAX_MEMORY_MB} MB cap")]
    MemoryTooLarge(u32),
    /// G5: the same nonce is billed once.
    #[error("invocation nonce was already recorded")]
    Duplicate,
}

/// The period totals for one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeriodSummary {
    pub lease_id: u64,
    pub invocations: u64,
    pub duration_ms_total: u64,
    /// Memory-milliseconds: memory_mb × duration_ms, summed. Billed as GB-seconds
    /// by the rate card, so it stays an exact integer here.
    pub mb_ms_total: u128,
}

impl PeriodSummary {
    /// The commitment: sha256 over the domain and the fixed-width totals.
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(SUMMARY_DOMAIN);
        h.update(self.lease_id.to_le_bytes());
        h.update(self.invocations.to_le_bytes());
        h.update(self.duration_ms_total.to_le_bytes());
        h.update(self.mb_ms_total.to_le_bytes());
        h.finalize().into()
    }
}

/// Records invocations for one period. Each nonce is counted once.
#[derive(Default)]
pub struct Meter {
    seen: HashMap<(u64, [u8; 16]), ()>,
    totals: HashMap<u64, PeriodSummary>,
}

impl Meter {
    pub fn record(&mut self, rec: InvocationRecord) -> Result<(), MeterError> {
        Self::check_caps(&rec)?;
        self.reserve(rec.lease_id, rec.nonce)?;
        self.bill(rec)
    }

    /// Takes a nonce before the target runs, so two calls with one nonce cannot both run.
    /// A refused call takes no nonce.
    pub fn reserve(&mut self, lease_id: u64, nonce: [u8; 16]) -> Result<(), MeterError> {
        if self.seen.insert((lease_id, nonce), ()).is_some() {
            return Err(MeterError::Duplicate);
        }
        Ok(())
    }

    /// Forgets the nonces of a lease that has ended: no call can reach it after that.
    pub fn forget_lease(&mut self, lease_id: u64) {
        self.seen.retain(|(lease, _), _| *lease != lease_id);
    }

    fn check_caps(rec: &InvocationRecord) -> Result<(), MeterError> {
        if rec.duration_ms > MAX_DURATION_MS {
            return Err(MeterError::DurationTooLong(rec.duration_ms));
        }
        if rec.memory_mb > MAX_MEMORY_MB {
            return Err(MeterError::MemoryTooLarge(rec.memory_mb));
        }
        Ok(())
    }

    /// Adds one completed call to the period totals. The nonce must be reserved first.
    pub fn bill(&mut self, rec: InvocationRecord) -> Result<(), MeterError> {
        Self::check_caps(&rec)?;
        let t = self.totals.entry(rec.lease_id).or_insert(PeriodSummary {
            lease_id: rec.lease_id,
            invocations: 0,
            duration_ms_total: 0,
            mb_ms_total: 0,
        });
        t.invocations += 1;
        t.duration_ms_total += rec.duration_ms;
        t.mb_ms_total += u128::from(rec.memory_mb) * u128::from(rec.duration_ms);
        Ok(())
    }

    /// Whether this nonce was already recorded for the function.
    pub fn seen(&self, lease_id: u64, nonce: &[u8; 16]) -> bool {
        self.seen.contains_key(&(lease_id, *nonce))
    }

    /// The summary for one function in this period, if it had any invocation.
    pub fn summary(&self, lease_id: u64) -> Option<PeriodSummary> {
        self.totals.get(&lease_id).copied()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AdmitError {
    #[error("this function already has {PER_FUNCTION_CONCURRENCY} invocations running")]
    FunctionBusy,
    #[error("this tenant already has {PER_TENANT_CONCURRENCY} invocations running")]
    TenantBusy,
}

#[derive(Default)]
struct Running {
    per_function: HashMap<u64, usize>,
    per_tenant: HashMap<[u8; 32], usize>,
}

/// Concurrency slots per function and per tenant. A slot is held by a
/// [`Permit`] and released when it drops, even on an error path.
#[derive(Clone, Default)]
pub struct Concurrency {
    running: Arc<Mutex<Running>>,
}

/// One running invocation. Dropping it frees its slots.
pub struct Permit {
    running: Arc<Mutex<Running>>,
    lease_id: u64,
    tenant: [u8; 32],
}

impl Concurrency {
    pub fn admit(&self, lease_id: u64, tenant: [u8; 32]) -> Result<Permit, AdmitError> {
        let mut running = self.running.lock().unwrap_or_else(|p| p.into_inner());
        let function = running.per_function.get(&lease_id).copied().unwrap_or(0);
        if function >= PER_FUNCTION_CONCURRENCY {
            return Err(AdmitError::FunctionBusy);
        }
        let tenant_count = running.per_tenant.get(&tenant).copied().unwrap_or(0);
        if tenant_count >= PER_TENANT_CONCURRENCY {
            return Err(AdmitError::TenantBusy);
        }
        *running.per_function.entry(lease_id).or_insert(0) += 1;
        *running.per_tenant.entry(tenant).or_insert(0) += 1;
        Ok(Permit {
            running: Arc::clone(&self.running),
            lease_id,
            tenant,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut running = self.running.lock().unwrap_or_else(|p| p.into_inner());
        release(&mut running.per_function, &self.lease_id);
        release(&mut running.per_tenant, &self.tenant);
    }
}

fn release<K: std::hash::Hash + Eq>(counts: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(lease: u64, nonce: u8, duration: u64, memory: u32) -> InvocationRecord {
        InvocationRecord {
            lease_id: lease,
            nonce: [nonce; 16],
            duration_ms: duration,
            memory_mb: memory,
        }
    }

    #[test]
    fn totals_accumulate_per_function() {
        let mut m = Meter::default();
        m.record(rec(7, 1, 100, 256)).unwrap();
        m.record(rec(7, 2, 50, 512)).unwrap();
        m.record(rec(8, 1, 10, 128)).unwrap();
        let s = m.summary(7).unwrap();
        assert_eq!(s.invocations, 2);
        assert_eq!(s.duration_ms_total, 150);
        assert_eq!(s.mb_ms_total, 256 * 100 + 512 * 50);
        assert_eq!(m.summary(8).unwrap().invocations, 1);
        assert_eq!(m.summary(9), None);
    }

    #[test]
    fn a_repeated_nonce_is_billed_once() {
        let mut m = Meter::default();
        m.record(rec(7, 1, 100, 256)).unwrap();
        assert_eq!(m.record(rec(7, 1, 100, 256)), Err(MeterError::Duplicate));
        assert_eq!(m.summary(7).unwrap().invocations, 1);
    }

    #[test]
    fn duration_and_memory_caps_are_enforced() {
        let mut m = Meter::default();
        assert_eq!(
            m.record(rec(7, 1, MAX_DURATION_MS + 1, 256)),
            Err(MeterError::DurationTooLong(MAX_DURATION_MS + 1))
        );
        assert_eq!(
            m.record(rec(7, 2, 100, MAX_MEMORY_MB + 1)),
            Err(MeterError::MemoryTooLarge(MAX_MEMORY_MB + 1))
        );
        assert_eq!(m.summary(7), None);
    }

    #[test]
    fn the_summary_hash_is_deterministic_and_tracks_every_total() {
        let mut m = Meter::default();
        m.record(rec(7, 1, 100, 256)).unwrap();
        let a = m.summary(7).unwrap().hash();
        assert_eq!(a, m.summary(7).unwrap().hash());
        m.record(rec(7, 2, 1, 1)).unwrap();
        assert_ne!(a, m.summary(7).unwrap().hash());
    }

    #[test]
    fn a_function_admits_at_most_its_concurrency_and_releases_on_drop() {
        let c = Concurrency::default();
        let tenant = [1u8; 32];
        let held: Vec<Permit> = (0..PER_FUNCTION_CONCURRENCY)
            .map(|_| c.admit(7, tenant).unwrap())
            .collect();
        assert_eq!(c.admit(7, tenant).err(), Some(AdmitError::FunctionBusy));
        // Another function of the same tenant is not blocked by this one.
        assert!(c.admit(8, tenant).is_ok());
        drop(held);
        assert!(c.admit(7, tenant).is_ok());
    }

    #[test]
    fn a_tenant_admits_at_most_its_concurrency_across_functions() {
        let c = Concurrency::default();
        let tenant = [2u8; 32];
        let held: Vec<Permit> = (0..PER_TENANT_CONCURRENCY as u64)
            .map(|lease| c.admit(lease, tenant).unwrap())
            .collect();
        assert_eq!(c.admit(99, tenant).err(), Some(AdmitError::TenantBusy));
        // Another tenant is not affected.
        assert!(c.admit(99, [3u8; 32]).is_ok());
        drop(held);
        assert!(c.admit(99, tenant).is_ok());
    }
}
