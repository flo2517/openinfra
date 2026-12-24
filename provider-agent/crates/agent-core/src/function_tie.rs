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

/// What a fetch keeps held until its pull has ended: the bytes it holds on Docker's disk and the
/// blobs its pull reads (IL34). The caller keeps it alive across the pull, and dropping it gives
/// the bytes back, on every path.
#[derive(Default)]
// The value is never read: it is held so that its drop gives the bytes back.
pub struct PullHold(#[allow(dead_code)] Option<Box<dyn std::any::Any + Send>>);

impl PullHold {
    /// A fetch that leaves nothing held (the lease already has the image).
    pub fn none() -> Self {
        Self(None)
    }

    /// Holds `hold` until this value is dropped.
    pub fn new<T: std::any::Any + Send>(hold: T) -> Self {
        Self(Some(Box::new(hold)))
    }
}

impl std::fmt::Debug for PullHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PullHold")
    }
}

/// Fetches a function's image again for its lease, and reports whether the lease's own
/// copy now holds it. Implemented by the layer fetch (ADR-077).
pub trait FunctionImageFetch: Send + Sync {
    /// The fetch; the returned hold lives until the caller's pull of the image has ended.
    fn fetch_for_function(
        &self,
        tenant: TenantAccount,
        lease: u64,
        manifest_digest: &str,
    ) -> Result<PullHold, FunctionFetchError>;

    /// The same fetch with a cancel flag (RD4): a set flag stops a download before its next
    /// blob. The default has no download to stop, so it ignores the flag.
    fn fetch_for_function_cancellable(
        &self,
        tenant: TenantAccount,
        lease: u64,
        manifest_digest: &str,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<PullHold, FunctionFetchError> {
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
    ) -> Result<PullHold, FunctionFetchError> {
        Err(FunctionFetchError::NotYet(
            "the image fetch for functions is not wired on this Agent yet".to_string(),
        ))
    }
}
