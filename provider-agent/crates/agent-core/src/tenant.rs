//! The tenant a workload belongs to, as the Agent can verify it.

/// The account that committed a workload's spec on chain.
///
/// It comes from one place only: the finalized lease of a spec delivered to
/// this Agent whose hash matches the lease's commitment
/// (`VerifiedSpec::tenant` in `agent-chain`). Never from a field of a
/// request, and never from a lease the Control Plane pushes: the account on
/// a custodial lease is the Control Plane's own, shared by all its users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantAccount([u8; 32]);

impl TenantAccount {
    /// Wraps the `consumer` of a finalized lease whose commitment the
    /// delivered spec matches. Callers outside `VerifiedSpec::tenant` are
    /// local state reading back what that call recorded, and tests.
    pub fn from_committed_lease(consumer: [u8; 32]) -> Self {
        Self(consumer)
    }

    pub fn account(&self) -> [u8; 32] {
        self.0
    }
}
