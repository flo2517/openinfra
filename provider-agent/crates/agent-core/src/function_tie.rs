//! Restart recovery for the image-to-tenant tie (ADR-077 I2).
//!
//! The grant lives in memory only. After a restart a stored function has no tenant to tie
//! to, so it is refused until its tenant's image is fetched again for its lease. The fetch
//! itself is the layer fetch (ADR-077); this module defines the call the Agent makes and its
//! three outcomes, so the recovery pass can be tested without the fetch.

use crate::TenantAccount;

/// The outcomes of a fetch for a function's image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FunctionFetchError {
    /// Not yet: the lease's copy is not there. Refused for now, tried again on the next pass.
    NotYet(String),
    /// The lease ended while the fetch was pending: the function is removed.
    LeaseEnded,
    /// Refused for good, with the reason. The function stays refused and is not retried.
    Refused(String),
}

/// Fetches a function's image again for its lease, and reports whether the lease's own
/// copy now holds it. Implemented by the layer fetch (ADR-077).
pub trait FunctionImageFetch: Send + Sync {
    fn fetch_for_function(
        &self,
        tenant: TenantAccount,
        lease: u64,
        manifest_digest: &str,
    ) -> Result<(), FunctionFetchError>;

    /// The same fetch with a cancel flag (RD4): a set flag stops a download before its next
    /// blob. The default has no download to stop, so it ignores the flag.
    fn fetch_for_function_cancellable(
        &self,
        tenant: TenantAccount,
        lease: u64,
        manifest_digest: &str,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<(), FunctionFetchError> {
        self.fetch_for_function(tenant, lease, manifest_digest)
    }
}

/// The fetch this build has: no fetch is wired for functions yet, so every restored function
/// waits. This is the fail-closed default; it never ties a function.
pub struct NotWiredFetch;

impl FunctionImageFetch for NotWiredFetch {
    fn fetch_for_function(
        &self,
        _tenant: TenantAccount,
        _lease: u64,
        _manifest_digest: &str,
    ) -> Result<(), FunctionFetchError> {
        Err(FunctionFetchError::NotYet(
            "the image fetch for functions is not wired on this Agent yet".to_string(),
        ))
    }
}
