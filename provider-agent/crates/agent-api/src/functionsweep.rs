//! Keeps the function table in step with finalized lease state (ADR-061 Stage 1).
//!
//! Each pass reads every stored function's lease at the finalized head. A lease
//! that is Created or Active marks its function live, which is what lets calls
//! run. A lease that has ended for any reason (completed, expired, disputed, or
//! no longer on chain) removes its function from the table and the store at once.
//! A read that fails leaves the function as it is: the liveness bound in
//! agent-core refuses calls once the last live read is older than it.

use std::collections::BTreeMap;

use agent_chain::codec::LeaseState;
use agent_chain::verifier::ChainVerifier;
use agent_core::function_tie::{FunctionFetchError, FunctionImageFetch};
use agent_core::invocation_service::{FunctionDeclaration, FunctionRegistry, InvocationService};
use agent_core::local_state::LocalState;
use agent_core::TenantAccount;

/// What one pass did, for the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub live: Vec<u64>,
    pub removed: Vec<u64>,
    pub unreadable: Vec<u64>,
}

/// One pass at unix second `now`.
pub async fn sweep_once(
    service: &InvocationService,
    store: &LocalState,
    chain: &dyn ChainVerifier,
    now: u64,
) -> Result<SweepReport, String> {
    let stored = store
        .functions()
        .map_err(|error| format!("local state read failed: {error}"))?;
    let mut report = SweepReport::default();
    for function in stored {
        let lease_id = function.lease_id;
        match chain.read_lease(lease_id).await {
            Ok(Some(lease)) if matches!(lease.state, LeaseState::Created | LeaseState::Active) => {
                service.mark_live(lease_id, now);
                report.live.push(lease_id);
            }
            Ok(Some(_)) | Ok(None) => {
                service.remove(lease_id);
                store
                    .remove_function(lease_id)
                    .map_err(|error| format!("removing lease {lease_id} failed: {error}"))?;
                report.removed.push(lease_id);
            }
            Err(_) => report.unreadable.push(lease_id),
        }
    }
    Ok(report)
}

/// A function restored after a restart: registered without a tenant, so it is refused, and
/// waiting for its tenant's image to be fetched again for its lease (ADR-077 I2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTie {
    pub declaration: FunctionDeclaration,
    pub lease_end_unix: u64,
}

/// What one recovery pass did, for the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TieReport {
    /// Tied: the function is registered with its tenant and serves again.
    pub tied: Vec<u64>,
    /// Still waiting for the fetch (not yet, or the chain could not be read); tried again.
    pub waiting: Vec<u64>,
    /// The chain could not be read for these leases; they stay refused and are tried again.
    pub unreadable: Vec<u64>,
    /// The lease ended: the function is gone.
    pub ended: Vec<u64>,
    /// Refused for good: the function stays refused, with the reason.
    pub refused: Vec<(u64, String)>,
}

/// One recovery pass at unix second `now`. A lease is read from the finalized chain, so the
/// tenant comes from the chain (`consumer`), never from a local file. Each pending function
/// is fetched for its lease; the three outcomes are the ones the fetch reports.
pub async fn recover_ties(
    pending: &mut BTreeMap<u64, PendingTie>,
    service: &InvocationService,
    store: &LocalState,
    chain: &dyn ChainVerifier,
    fetch: &dyn FunctionImageFetch,
    registry: &dyn FunctionRegistry,
    now: u64,
) -> TieReport {
    let mut report = TieReport::default();
    let lease_ids: Vec<u64> = pending.keys().copied().collect();
    for lease_id in lease_ids {
        let lease = match chain.read_lease(lease_id).await {
            Err(_) => {
                report.unreadable.push(lease_id);
                continue;
            }
            Ok(Some(lease)) if matches!(lease.state, LeaseState::Created | LeaseState::Active) => {
                lease
            }
            Ok(_) => {
                // The lease ended (or is gone): its function is removed, as the sweep does.
                pending.remove(&lease_id);
                service.remove(lease_id);
                let _ = store.remove_function(lease_id);
                report.ended.push(lease_id);
                continue;
            }
        };
        let tenant = TenantAccount::from_committed_lease(lease.consumer);
        let Some(entry) = pending.get(&lease_id).cloned() else {
            continue;
        };
        match fetch.fetch_for_function(tenant, lease_id, &entry.declaration.image_digest) {
            Ok(()) => {
                let mut declaration = entry.declaration.clone();
                declaration.tenant = Some(tenant);
                match registry.register(lease_id, &declaration, entry.lease_end_unix) {
                    Ok(()) => {
                        pending.remove(&lease_id);
                        service.mark_live(lease_id, now);
                        report.tied.push(lease_id);
                    }
                    Err(_) => report.waiting.push(lease_id),
                }
            }
            Err(FunctionFetchError::NotYet(_)) => report.waiting.push(lease_id),
            Err(FunctionFetchError::LeaseEnded) => {
                pending.remove(&lease_id);
                service.remove(lease_id);
                let _ = store.remove_function(lease_id);
                report.ended.push(lease_id);
            }
            Err(FunctionFetchError::Refused(reason)) => {
                pending.remove(&lease_id);
                report.refused.push((lease_id, reason));
            }
        }
    }
    report
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use agent_chain::codec::Lease;
    use agent_chain::verifier::ChainError;
    use agent_core::invocation_service::{InvocationTarget, ReservedFunction};
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    struct Target;

    #[async_trait]
    impl InvocationTarget for Target {
        async fn run(&self, _lease_id: u64, _body: &[u8]) -> Result<Vec<u8>, String> {
            Ok(Vec::new())
        }
    }

    /// Chain doubles: a lease per id, or the chain unreachable.
    struct Chain {
        leases: Mutex<BTreeMap<u64, Lease>>,
        reachable: Mutex<bool>,
    }

    #[async_trait]
    impl ChainVerifier for Chain {
        fn source_name(&self) -> &'static str {
            "mock"
        }
        async fn finalized_head(&self) -> Result<agent_chain::verifier::FinalizedHead, ChainError> {
            unimplemented!()
        }
        async fn runtime_version(
            &self,
        ) -> Result<agent_chain::verifier::RuntimeVersionInfo, ChainError> {
            unimplemented!()
        }
        async fn lag_status(&self) -> Result<agent_chain::verifier::LagStatus, ChainError> {
            unimplemented!()
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(None)
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            Ok(Vec::new())
        }
        async fn read_lease(&self, lease_id: u64) -> Result<Option<Lease>, ChainError> {
            if !*self.reachable.lock().unwrap() {
                return Err(ChainError::Rpc("the chain is not reachable".into()));
            }
            Ok(self.leases.lock().unwrap().get(&lease_id).cloned())
        }
        fn genesis_hash(&self) -> Option<[u8; 32]> {
            None
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            unimplemented!()
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!()
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!()
        }
        fn expected_runtime_version(&self) -> agent_chain::verifier::ExpectedRuntimeVersion {
            agent_chain::verifier::ExpectedRuntimeVersion {
                spec_version: 0,
                transaction_version: 0,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
    }

    fn lease(consumer: u8, state: LeaseState) -> Lease {
        Lease {
            provider: [1; 32],
            consumer: [consumer; 32],
            resource_hash: [0; 32],
            start: 0,
            end: 1_000,
            state,
        }
    }

    /// A fetch double with a scripted outcome, recording who it was asked for.
    struct Fetch {
        outcome: Mutex<Result<(), FunctionFetchError>>,
        asked: Mutex<Vec<(TenantAccount, u64)>>,
    }

    impl FunctionImageFetch for Fetch {
        fn fetch_for_function(
            &self,
            tenant: TenantAccount,
            lease: u64,
            _manifest_digest: &str,
        ) -> Result<(), FunctionFetchError> {
            self.asked.lock().unwrap().push((tenant, lease));
            self.outcome.lock().unwrap().clone()
        }
    }

    /// The registry double: records each registration and the tenant it carried.
    #[derive(Default)]
    struct Registry {
        registered: Mutex<Vec<(u64, Option<TenantAccount>)>>,
    }

    impl FunctionRegistry for Registry {
        fn register(
            &self,
            lease_id: u64,
            declaration: &FunctionDeclaration,
            _lease_end_unix: u64,
        ) -> Result<(), String> {
            self.registered
                .lock()
                .unwrap()
                .push((lease_id, declaration.tenant));
            Ok(())
        }
        fn mark_live(&self, _lease_id: u64, _now_unix: u64) {}
    }

    /// A restart: the function is in the store and in the table, untied, and pending.
    fn restarted(
        lease_id: u64,
    ) -> (
        InvocationService,
        LocalState,
        BTreeMap<u64, PendingTie>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalState::open(dir.path()).unwrap();
        store
            .store_function(&agent_core::local_state::StoredFunction {
                lease_id,
                image_digest: DIGEST.to_string(),
                memory_mb: 128,
                max_duration_ms: 1_000,
                lease_end_unix: 1_000,
            })
            .unwrap();
        let service =
            InvocationService::new(vec![
                ReservedFunction::new(lease_id, 128, Arc::new(Target)).unwrap()
            ]);
        let mut pending = BTreeMap::new();
        pending.insert(
            lease_id,
            PendingTie {
                declaration: FunctionDeclaration {
                    image_digest: DIGEST.to_string(),
                    memory_mb: 128,
                    max_duration_ms: 1_000,
                    tenant: None,
                },
                lease_end_unix: 1_000,
            },
        );
        (service, store, pending, dir)
    }

    fn chain_with(lease_id: u64, lease: Lease) -> Chain {
        let mut leases = BTreeMap::new();
        leases.insert(lease_id, lease);
        Chain {
            leases: Mutex::new(leases),
            reachable: Mutex::new(true),
        }
    }

    fn fetch_with(outcome: Result<(), FunctionFetchError>) -> Fetch {
        Fetch {
            outcome: Mutex::new(outcome),
            asked: Mutex::new(Vec::new()),
        }
    }

    #[tokio::test]
    async fn restart_then_recovery_ties_the_function_to_the_chain_tenant() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &registry,
            10,
        )
        .await;
        assert_eq!(report.tied, vec![7]);
        assert!(pending.is_empty());
        // The tenant came from the finalized lease's consumer.
        assert_eq!(
            *registry.registered.lock().unwrap(),
            vec![(7, Some(TenantAccount::from_committed_lease([5; 32])))]
        );
        assert_eq!(
            *fetch.asked.lock().unwrap(),
            vec![(TenantAccount::from_committed_lease([5; 32]), 7)]
        );
    }

    #[tokio::test]
    async fn restart_with_the_lease_ended_removes_the_function() {
        let (service, store, mut pending, _dir) = restarted(8);
        // The lease completed while the Agent was down: the sweep removes it, then recovery
        // finds nothing live to tie.
        let chain = chain_with(8, lease(5, LeaseState::Completed));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        crate::functionsweep::sweep_once(&service, &store, &chain, 10)
            .await
            .unwrap();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &registry,
            10,
        )
        .await;
        assert_eq!(report.ended, vec![8]);
        assert!(pending.is_empty());
        assert!(
            store.functions().unwrap().is_empty(),
            "the store no longer holds it"
        );
        assert!(
            fetch.asked.lock().unwrap().is_empty(),
            "no fetch for an ended lease"
        );
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn restart_with_the_chain_unreachable_refuses_and_retries_until_it_answers() {
        let (service, store, mut pending, _dir) = restarted(9);
        let chain = chain_with(9, lease(5, LeaseState::Active));
        *chain.reachable.lock().unwrap() = false;
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &registry,
            10,
        )
        .await;
        assert_eq!(report.unreadable, vec![9]);
        assert_eq!(pending.len(), 1, "the function stays pending, refused");
        assert!(fetch.asked.lock().unwrap().is_empty());
        // The chain answers on the next pass: the function is tied then.
        *chain.reachable.lock().unwrap() = true;
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &registry,
            20,
        )
        .await;
        assert_eq!(report.tied, vec![9]);
        assert!(pending.is_empty());
    }

    #[tokio::test]
    async fn a_fetch_not_yet_done_keeps_the_function_waiting() {
        let (service, store, mut pending, _dir) = restarted(10);
        let chain = chain_with(10, lease(5, LeaseState::Active));
        let fetch = fetch_with(Err(FunctionFetchError::NotYet(
            "the copy is not there yet".into(),
        )));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &registry,
            10,
        )
        .await;
        assert_eq!(report.waiting, vec![10]);
        assert_eq!(pending.len(), 1);
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refused_fetch_is_permanent_and_carries_its_reason() {
        let (service, store, mut pending, _dir) = restarted(11);
        let chain = chain_with(11, lease(5, LeaseState::Active));
        let fetch = fetch_with(Err(FunctionFetchError::Refused(
            "the manifest is not canonical".into(),
        )));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &registry,
            10,
        )
        .await;
        assert_eq!(
            report.refused,
            vec![(11, "the manifest is not canonical".to_string())]
        );
        assert!(pending.is_empty(), "not retried");
        assert!(registry.registered.lock().unwrap().is_empty(), "never tied");
    }

    #[test]
    fn the_fail_closed_fetch_never_ties() {
        let outcome = agent_core::function_tie::NotWiredFetch.fetch_for_function(
            TenantAccount::from_committed_lease([5; 32]),
            7,
            DIGEST,
        );
        assert!(matches!(outcome, Err(FunctionFetchError::NotYet(_))));
    }
}
