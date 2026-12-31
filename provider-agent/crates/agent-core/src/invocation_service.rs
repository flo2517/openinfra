//! The invocation path for reserved-lease functions (ADR-061 Stage 1).
//!
//! The service routes an authorized invocation to the target that runs the
//! function's container, enforces the duration cap with a real timeout, and
//! bills the invocation once. Off by default: nothing constructs the service
//! until the start-up wiring (`functions.enabled`) is added, and no RPC exposes
//! it yet (that needs the protobuf change and regeneration).
//!
//! Timeout contract: when the duration elapses, the target's future is dropped.
//! The real target must stop its container when that happens (kill on drop), or
//! the timeout does not free the resources.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::invocation::{
    AdmitError, Concurrency, InvocationRecord, Meter, MeterError, MAX_DURATION_MS, MAX_MEMORY_MB,
};

/// The verified tenant (defined with the gate in `callerauth`).
pub use crate::callerauth::VerifiedTenant;

/// Runs one invocation of a reserved function. The implementation owns the
/// container and must stop it when the returned future is dropped.
#[async_trait::async_trait]
pub trait InvocationTarget: Send + Sync {
    async fn run(&self, lease_id: u64, body: &[u8]) -> Result<Vec<u8>, String>;
}

/// A function that holds a reserved lease on this Agent.
pub struct ReservedFunction {
    lease_id: u64,
    memory_mb: u32,
    target: Arc<dyn InvocationTarget>,
    max_duration_ms: u64,
    lease_end_unix: Option<u64>,
    /// Unix second of the last finalized read that showed the lease live (0 = never).
    live_at: AtomicU64,
    /// Set once the function is registered for its tenant after its image was fetched and pulled
    /// (FN18). Only a tied function is kept live by the sweep.
    tied: std::sync::atomic::AtomicBool,
}

/// How long a function may run on its last finalized read of its lease before
/// calls are refused: four lease-sweep cycles (15 s each). Past it the Agent
/// cannot tell the lease is still live, so it refuses rather than guess (ADR-044 §4).
pub const LIVENESS_BOUND_SECS: u64 = 60;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReservedError {
    #[error("function memory {0} MB exceeds the {MAX_MEMORY_MB} MB cap")]
    MemoryTooLarge(u32),
}

impl ReservedFunction {
    pub fn new(
        lease_id: u64,
        memory_mb: u32,
        target: Arc<dyn InvocationTarget>,
    ) -> Result<Self, ReservedError> {
        if memory_mb > MAX_MEMORY_MB {
            return Err(ReservedError::MemoryTooLarge(memory_mb));
        }
        Ok(Self {
            lease_id,
            memory_mb,
            target,
            max_duration_ms: MAX_DURATION_MS,
            lease_end_unix: None,
            live_at: AtomicU64::new(0),
            tied: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Whether the last finalized read of the lease is within `bound_secs` of `now`.
    pub fn live_within(&self, now: u64, bound_secs: u64) -> bool {
        let at = self.live_at.load(Ordering::SeqCst);
        at != 0 && now.saturating_sub(at) <= bound_secs
    }

    /// Sets the function's own duration cap (never above the Agent's) and the
    /// unix second its lease ends, after which [`InvocationService::expire`]
    /// removes it. A cap of 0 means the Agent's default.
    pub fn with_bounds(mut self, max_duration_ms: u64, lease_end_unix: Option<u64>) -> Self {
        self.max_duration_ms = if max_duration_ms == 0 {
            MAX_DURATION_MS
        } else {
            max_duration_ms.min(MAX_DURATION_MS)
        };
        self.lease_end_unix = lease_end_unix;
        self
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvokeError {
    #[error("no reserved function on this Agent for that lease")]
    UnknownFunction,
    #[error("the lease's state has not been read within the liveness bound: refusing the call")]
    LeaseNotLive,
    #[error(transparent)]
    Admit(#[from] AdmitError),
    #[error(transparent)]
    Meter(#[from] MeterError),
    #[error("the function did not finish within its time limit")]
    Timeout,
    #[error("the function failed: {0}")]
    TargetFailed(String),
}

/// The timeout a request gets: its own request, clamped to `1..=MAX_DURATION_MS`.
pub fn effective_timeout_ms(requested_ms: u64) -> u64 {
    requested_ms.clamp(1, MAX_DURATION_MS)
}

pub struct InvocationService {
    functions: RwLock<HashMap<u64, Arc<ReservedFunction>>>,
    concurrency: Concurrency,
    /// Shared with the call task, which bills the call even when the caller has left.
    meter: Arc<Mutex<Meter>>,
}

impl InvocationService {
    pub fn new(functions: Vec<ReservedFunction>) -> Self {
        Self {
            functions: RwLock::new(
                functions
                    .into_iter()
                    .map(|f| (f.lease_id, Arc::new(f)))
                    .collect(),
            ),
            concurrency: Concurrency::default(),
            meter: Arc::new(Mutex::new(Meter::default())),
        }
    }

    /// Runs one authorized invocation. The caller must already be verified (the
    /// tenant gate); this checks the function, the nonce, the slots and the
    /// time limit. Each nonce is billed once, including timeouts and failures,
    /// because the container ran.
    pub async fn invoke(
        &self,
        tenant: [u8; 32],
        lease_id: u64,
        nonce: [u8; 16],
        body: &[u8],
        requested_timeout_ms: u64,
    ) -> Result<Vec<u8>, InvokeError> {
        let function = self
            .functions
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&lease_id)
            .cloned()
            .ok_or(InvokeError::UnknownFunction)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if !function.live_within(now, LIVENESS_BOUND_SECS) {
            return Err(InvokeError::LeaseNotLive);
        }
        let permit = self.concurrency.admit(lease_id, tenant)?;
        // The nonce is taken before the target runs: a second call with it is refused here.
        self.meter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reserve(lease_id, nonce)
            .map_err(InvokeError::Meter)?;
        let limit = Duration::from_millis(
            effective_timeout_ms(requested_timeout_ms).min(function.max_duration_ms),
        );
        // The call runs in a task of its own, which owns the slot, the time limit, the target and
        // the bill. A caller that leaves (its future is dropped) stops nothing: the call runs to its
        // end or its limit, is billed once, and gives its slot back only after that.
        let meter = Arc::clone(&self.meter);
        let body = body.to_vec();
        let call = tokio::spawn(async move {
            let _permit = permit;
            let started = Instant::now();
            let outcome = tokio::time::timeout(limit, function.target.run(lease_id, &body)).await;
            let elapsed_ms = (started.elapsed().as_millis() as u64).min(MAX_DURATION_MS);
            let billed = meter
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .bill(InvocationRecord {
                    lease_id,
                    nonce,
                    duration_ms: elapsed_ms,
                    memory_mb: function.memory_mb,
                });
            (outcome, billed)
        });
        let (outcome, billed) = call.await.map_err(|error| {
            InvokeError::TargetFailed(format!("the call ended abnormally: {error}"))
        })?;
        billed.map_err(InvokeError::Meter)?;
        match outcome {
            Err(_elapsed) => Err(InvokeError::Timeout),
            Ok(Err(message)) => Err(InvokeError::TargetFailed(message)),
            Ok(Ok(output)) => Ok(output),
        }
    }

    /// Adds or replaces the function for a lease (ADR-045 Amendment 5: a verified
    /// function spec registers here, never as a workload).
    pub fn register(&self, function: ReservedFunction) {
        self.functions
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(function.lease_id, Arc::new(function));
    }

    /// Records that a finalized read showed the function's lease live at `now_unix`.
    /// Returns false when no function is registered for it.
    pub fn mark_live(&self, lease_id: u64, now_unix: u64) -> bool {
        let functions = self.functions.read().unwrap_or_else(|p| p.into_inner());
        match functions.get(&lease_id) {
            Some(function) => {
                function.live_at.store(now_unix.max(1), Ordering::SeqCst);
                true
            }
            None => false,
        }
    }

    /// Records that a function is tied: registered for its tenant after its image was fetched and
    /// pulled. Returns false when no function is registered for the lease.
    pub fn mark_tied(&self, lease_id: u64) -> bool {
        match self
            .functions
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&lease_id)
        {
            Some(function) => {
                function
                    .tied
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                true
            }
            None => false,
        }
    }

    /// Whether a function is registered for the lease, tied or not.
    pub fn contains(&self, lease_id: u64) -> bool {
        self.functions
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&lease_id)
    }

    /// Whether a function has been tied (FN18). A restored function waiting for its image is
    /// registered but not tied.
    pub fn is_tied(&self, lease_id: u64) -> bool {
        self.functions
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&lease_id)
            .is_some_and(|f| f.tied.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Removes every function whose lease ended at or before `now_unix`, and
    /// returns their lease ids. Called on the Agent's expiry cadence.
    pub fn expire(&self, now_unix: u64) -> Vec<u64> {
        let mut functions = self.functions.write().unwrap_or_else(|p| p.into_inner());
        let ended: Vec<u64> = functions
            .iter()
            .filter(|(_, f)| f.lease_end_unix.is_some_and(|end| end <= now_unix))
            .map(|(lease, _)| *lease)
            .collect();
        for lease in &ended {
            functions.remove(lease);
            self.meter
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .forget_lease(*lease);
        }
        ended
    }

    /// Removes a lease's function. Returns whether one was present.
    pub fn remove(&self, lease_id: u64) -> bool {
        let removed = self
            .functions
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&lease_id)
            .is_some();
        self.meter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .forget_lease(lease_id);
        removed
    }

    /// The period summary for a function, as the chain commitment hashes it.
    pub fn summary_hash(&self, lease_id: u64) -> Option<[u8; 32]> {
        self.meter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .summary(lease_id)
            .map(|s| s.hash())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Echoes its input and counts calls.
    struct Echo(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl InvocationTarget for Echo {
        async fn run(&self, _: u64, body: &[u8]) -> Result<Vec<u8>, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(body.to_vec())
        }
    }

    /// Sleeps far longer than any test timeout. Sets `dropped` if its future is
    /// cancelled, which is what a real container kill must observe.
    struct Slow(Arc<AtomicBool>);
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    #[async_trait::async_trait]
    impl InvocationTarget for Slow {
        async fn run(&self, _: u64, _: &[u8]) -> Result<Vec<u8>, String> {
            let _guard = DropFlag(self.0.clone());
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(Vec::new())
        }
    }

    struct Failing;
    #[async_trait::async_trait]
    impl InvocationTarget for Failing {
        async fn run(&self, _: u64, _: &[u8]) -> Result<Vec<u8>, String> {
            Err("boom".to_string())
        }
    }

    const TENANT: [u8; 32] = [9; 32];

    #[test]
    fn a_name_follows_the_builder_pattern() {
        assert!(valid_image_name("registry.example/fn"));
        assert!(valid_image_name("a1-b2_c.d"));
        assert!(!valid_image_name(""));
        assert!(!valid_image_name("Upper/Case"));
        assert!(!valid_image_name("-leading"));
        assert!(!valid_image_name("double//sep"));
        assert!(!valid_image_name("trailing-"));
        assert!(!valid_image_name("has space"));
    }

    #[tokio::test]
    async fn a_reserved_function_runs_once_and_a_repeated_nonce_is_refused_before_running() {
        let calls = Arc::new(AtomicUsize::new(0));
        let f = ReservedFunction::new(7, 256, Arc::new(Echo(calls.clone()))).unwrap();
        let svc = InvocationService::new(vec![f]);
        svc.mark_live(7, test_now());
        let out = svc.invoke(TENANT, 7, [1; 16], b"hi", 1_000).await.unwrap();
        assert_eq!(out, b"hi");
        assert_eq!(
            svc.invoke(TENANT, 7, [1; 16], b"hi", 1_000).await,
            Err(InvokeError::Meter(MeterError::Duplicate))
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the duplicate never reached the target"
        );
        assert!(svc.summary_hash(7).is_some());
    }

    /// Sleeps, so two calls overlap, then counts the run.
    struct Overlapping(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl InvocationTarget for Overlapping {
        async fn run(&self, _: u64, body: &[u8]) -> Result<Vec<u8>, String> {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(body.to_vec())
        }
    }

    #[tokio::test]
    async fn two_simultaneous_calls_with_one_nonce_run_the_target_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let f = ReservedFunction::new(7, 256, Arc::new(Overlapping(calls.clone()))).unwrap();
        let svc = InvocationService::new(vec![f]);
        svc.mark_live(7, test_now());
        let (first, second) = tokio::join!(
            svc.invoke(TENANT, 7, [4; 16], b"a", 1_000),
            svc.invoke(TENANT, 7, [4; 16], b"a", 1_000)
        );
        let outcomes = [first, second];
        assert_eq!(
            outcomes.iter().filter(|r| r.is_ok()).count(),
            1,
            "exactly one call may run: {outcomes:?}"
        );
        assert!(outcomes.contains(&Err(InvokeError::Meter(MeterError::Duplicate))));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_unknown_lease_is_refused() {
        let svc = InvocationService::new(Vec::new());
        assert_eq!(
            svc.invoke(TENANT, 99, [1; 16], b"x", 1_000).await,
            Err(InvokeError::UnknownFunction)
        );
    }

    #[tokio::test]
    async fn a_timeout_ends_the_call_cancels_the_target_and_is_billed() {
        let dropped = Arc::new(AtomicBool::new(false));
        let f = ReservedFunction::new(7, 128, Arc::new(Slow(dropped.clone()))).unwrap();
        let svc = InvocationService::new(vec![f]);
        svc.mark_live(7, test_now());
        let started = Instant::now();
        let result = svc.invoke(TENANT, 7, [2; 16], b"x", 50).await;
        assert_eq!(result, Err(InvokeError::Timeout));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the call returned at the timeout"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the target was cancelled, so its container can be killed"
        );
        assert!(
            svc.summary_hash(7).is_some(),
            "the timed-out invocation was billed once"
        );
    }

    /// Starts, then waits for release. Counts its runs.
    struct Gated {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        runs: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl InvocationTarget for Gated {
        async fn run(&self, _: u64, _: &[u8]) -> Result<Vec<u8>, String> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            self.release.notified().await;
            Ok(b"done".to_vec())
        }
    }

    #[tokio::test]
    async fn a_caller_that_leaves_mid_call_is_billed_once_and_the_slot_is_held_until_the_target_ends(
    ) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let runs = Arc::new(AtomicUsize::new(0));
        let target = Gated {
            started: started.clone(),
            release: release.clone(),
            runs: runs.clone(),
        };
        let f = ReservedFunction::new(70, 64, Arc::new(target)).unwrap();
        let svc = Arc::new(InvocationService::new(vec![f]));
        svc.mark_live(70, test_now());
        let caller = {
            let svc = svc.clone();
            tokio::spawn(async move { svc.invoke(TENANT, 70, [21; 16], b"x", 20_000).await })
        };
        started.notified().await;
        // The client goes away while the target is still running.
        caller.abort();
        let _ = caller.await;

        // The call still holds its slot: only the other three are free.
        let mut held = Vec::new();
        while let Ok(permit) = svc.concurrency.admit(70, TENANT) {
            held.push(permit);
        }
        assert_eq!(
            held.len(),
            crate::invocation::PER_FUNCTION_CONCURRENCY - 1,
            "the abandoned call keeps its slot while the target runs"
        );
        drop(held);

        release.notify_one();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let billed = svc
                .meter
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .summary(70)
                .map(|s| s.invocations);
            if billed == Some(1) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the abandoned call was never billed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1, "the target ran once");
        // The bill lands just before the task ends and frees the slot, so poll for the slot too.
        loop {
            if svc.concurrency.admit(70, TENANT).is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "the slot was never given back");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn a_failing_target_is_reported_and_billed() {
        let f = ReservedFunction::new(7, 128, Arc::new(Failing)).unwrap();
        let svc = InvocationService::new(vec![f]);
        svc.mark_live(7, test_now());
        assert_eq!(
            svc.invoke(TENANT, 7, [3; 16], b"x", 1_000).await,
            Err(InvokeError::TargetFailed("boom".to_string()))
        );
        assert!(svc.summary_hash(7).is_some());
    }

    #[tokio::test]
    async fn a_function_at_its_concurrency_limit_runs_nothing_more() {
        let calls = Arc::new(AtomicUsize::new(0));
        let f = ReservedFunction::new(7, 128, Arc::new(Echo(calls.clone()))).unwrap();
        let svc = InvocationService::new(vec![f]);
        svc.mark_live(7, test_now());
        let held: Vec<_> = (0..crate::invocation::PER_FUNCTION_CONCURRENCY)
            .map(|_| svc.concurrency.admit(7, TENANT).unwrap())
            .collect();
        assert_eq!(
            svc.invoke(TENANT, 7, [4; 16], b"x", 1_000).await,
            Err(InvokeError::Admit(AdmitError::FunctionBusy))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(held);
        assert!(svc.invoke(TENANT, 7, [5; 16], b"x", 1_000).await.is_ok());
    }

    #[test]
    fn a_function_over_the_memory_cap_is_refused_at_construction() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = ReservedFunction::new(7, MAX_MEMORY_MB + 1, Arc::new(Echo(calls)));
        assert!(matches!(result, Err(ReservedError::MemoryTooLarge(_))));
    }

    #[test]
    fn the_requested_timeout_is_clamped_to_the_cap() {
        assert_eq!(effective_timeout_ms(0), 1);
        assert_eq!(effective_timeout_ms(1_000), 1_000);
        assert_eq!(effective_timeout_ms(u64::MAX), MAX_DURATION_MS);
    }
}

/// A function declared by a sealed spec (ADR-045 Amendment 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionDeclaration {
    pub image_digest: String,
    pub memory_mb: u32,
    pub max_duration_ms: u64,
    /// The tenant of the finalized lease, for the image-to-tenant tie (ADR-077 I2).
    /// `None` when the function comes without one (restart, static config): its
    /// image has no grant to be checked against, so its calls are refused.
    pub tenant: Option<crate::tenant::TenantAccount>,
}

/// The builder's name pattern (control-plane tenantclient `digestRef`):
/// `^[a-z0-9]+([._/:-][a-z0-9]+)*$`, applied before the `@sha256:` part.
pub fn valid_image_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let is_sep = |b: u8| matches!(b, b'.' | b'_' | b'/' | b':' | b'-');
    let mut after_sep = true; // the name must start with a letter or digit
    for b in name.bytes() {
        if is_sep(b) {
            if after_sep {
                return false; // no leading or doubled separator
            }
            after_sep = true;
        } else if matches!(b, b'a'..=b'z' | b'0'..=b'9') {
            after_sep = false;
        } else {
            return false;
        }
    }
    !after_sep // the name must end with a letter or digit
}

/// Checks a declaration before anything is registered. Every refusal names its
/// rule, so the Agent's log says why a spec was not admitted.
pub fn validate_declaration(d: &FunctionDeclaration) -> Result<(), String> {
    let Some((name, digest)) = d.image_digest.split_once("@sha256:") else {
        return Err(
            "the image must be pinned by digest (name@sha256:<hex>); a tag is refused".into(),
        );
    };
    if !valid_image_name(name) {
        return Err(
            "the image name must match the builder's pattern: lowercase letters and digits, \
             with single separators . _ / : -"
                .into(),
        );
    }
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("the digest must be 64 lowercase hex characters".into());
    }
    if d.memory_mb == 0 || d.memory_mb > MAX_MEMORY_MB {
        return Err(format!("memory must be 1..={MAX_MEMORY_MB} MB"));
    }
    if d.max_duration_ms > MAX_DURATION_MS {
        return Err(format!("the duration may not exceed {MAX_DURATION_MS} ms"));
    }
    Ok(())
}

/// Where a verified function spec is registered. Implemented where the Docker
/// target can be built (agent-cli), so the delivery component stays free of Docker.
pub trait FunctionRegistry: Send + Sync {
    /// Registers the function for a verified lease. `lease_end_unix` is the
    /// unix second the lease ends; the function is removed after it.
    fn register(
        &self,
        lease_id: u64,
        declaration: &FunctionDeclaration,
        lease_end_unix: u64,
    ) -> Result<(), String>;

    /// Records a finalized read of the lease that showed it live at `now_unix`.
    fn mark_live(&self, lease_id: u64, now_unix: u64);
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    fn decl(digest: &str, memory: u32, duration: u64) -> FunctionDeclaration {
        FunctionDeclaration {
            image_digest: digest.to_string(),
            memory_mb: memory,
            max_duration_ms: duration,
            tenant: None,
        }
    }

    fn good() -> String {
        format!("registry.example/fn@sha256:{}", "a".repeat(64))
    }

    #[test]
    fn a_digest_pinned_declaration_within_the_caps_is_valid() {
        assert_eq!(validate_declaration(&decl(&good(), 256, 0)), Ok(()));
        assert_eq!(
            validate_declaration(&decl(&good(), 256, MAX_DURATION_MS)),
            Ok(())
        );
    }

    #[test]
    fn invalid_blocks_are_refused_with_their_rule() {
        assert!(validate_declaration(&decl("registry.example/fn:latest", 256, 0)).is_err());
        assert!(validate_declaration(&decl("@sha256:".to_string().as_str(), 256, 0)).is_err());
        let upper = format!("x@sha256:{}", "A".repeat(64));
        assert!(validate_declaration(&decl(&upper, 256, 0)).is_err());
        assert!(
            validate_declaration(&decl(&format!("x@sha256:{}", "a".repeat(63)), 256, 0)).is_err()
        );
        assert!(validate_declaration(&decl(&good(), 0, 0)).is_err());
        assert!(validate_declaration(&decl(&good(), MAX_MEMORY_MB + 1, 0)).is_err());
        assert!(validate_declaration(&decl(&good(), 256, MAX_DURATION_MS + 1)).is_err());
    }

    #[tokio::test]
    async fn a_function_is_removed_once_its_lease_ends() {
        struct Echo;
        #[async_trait::async_trait]
        impl InvocationTarget for Echo {
            async fn run(&self, _: u64, body: &[u8]) -> Result<Vec<u8>, String> {
                Ok(body.to_vec())
            }
        }
        let svc = InvocationService::new(Vec::new());
        svc.register(
            ReservedFunction::new(7, 128, Arc::new(Echo))
                .unwrap()
                .with_bounds(0, Some(1_000)),
        );
        assert!(svc.expire(999).is_empty());
        assert_eq!(svc.expire(1_000), vec![7]);
        assert_eq!(
            svc.invoke([1; 32], 7, [4; 16], b"x", 1_000).await,
            Err(InvokeError::UnknownFunction)
        );
    }

    #[test]
    fn a_function_cannot_raise_the_duration_cap() {
        struct Echo;
        #[async_trait::async_trait]
        impl InvocationTarget for Echo {
            async fn run(&self, _: u64, body: &[u8]) -> Result<Vec<u8>, String> {
                Ok(body.to_vec())
            }
        }
        let f = ReservedFunction::new(1, 128, Arc::new(Echo))
            .unwrap()
            .with_bounds(MAX_DURATION_MS * 2, None);
        assert_eq!(f.max_duration_ms, MAX_DURATION_MS);
        let g = ReservedFunction::new(1, 128, Arc::new(Echo))
            .unwrap()
            .with_bounds(5_000, None);
        assert_eq!(g.max_duration_ms, 5_000);
    }

    #[tokio::test]
    async fn a_registered_function_runs_and_a_removed_one_does_not() {
        struct Echo;
        #[async_trait::async_trait]
        impl InvocationTarget for Echo {
            async fn run(&self, _: u64, body: &[u8]) -> Result<Vec<u8>, String> {
                Ok(body.to_vec())
            }
        }
        let svc = InvocationService::new(Vec::new());
        assert_eq!(
            svc.invoke([1; 32], 5, [1; 16], b"x", 1_000).await,
            Err(InvokeError::UnknownFunction)
        );
        svc.register(ReservedFunction::new(5, 128, Arc::new(Echo)).unwrap());
        svc.mark_live(5, test_now());
        assert_eq!(
            svc.invoke([1; 32], 5, [2; 16], b"x", 1_000).await.unwrap(),
            b"x"
        );
        assert!(svc.remove(5));
        assert_eq!(
            svc.invoke([1; 32], 5, [3; 16], b"x", 1_000).await,
            Err(InvokeError::UnknownFunction)
        );
    }
}

/// The wall clock for tests that run a live function.
#[cfg(test)]
fn test_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(test)]
mod liveness_tests {
    use super::*;

    struct Echo;
    #[async_trait::async_trait]
    impl InvocationTarget for Echo {
        async fn run(&self, _: u64, body: &[u8]) -> Result<Vec<u8>, String> {
            Ok(body.to_vec())
        }
    }

    #[tokio::test]
    async fn a_function_never_read_live_or_read_too_long_ago_is_refused() {
        let svc =
            InvocationService::new(vec![ReservedFunction::new(3, 64, Arc::new(Echo)).unwrap()]);
        assert_eq!(
            svc.invoke([1; 32], 3, [1; 16], b"x", 1_000).await,
            Err(InvokeError::LeaseNotLive),
            "a registered function with no finalized read is not served"
        );
        svc.mark_live(3, test_now() - LIVENESS_BOUND_SECS - 1);
        assert_eq!(
            svc.invoke([1; 32], 3, [2; 16], b"x", 1_000).await,
            Err(InvokeError::LeaseNotLive),
            "a last read older than the bound is refused"
        );
        svc.mark_live(3, test_now());
        assert_eq!(
            svc.invoke([1; 32], 3, [3; 16], b"x", 1_000).await.unwrap(),
            b"x"
        );
    }
}
