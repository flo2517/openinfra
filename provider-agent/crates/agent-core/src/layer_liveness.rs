//! ADR-077: what a finalized-lease read says about a function's lease, for the layer fetch's
//! `LiveRead`. The read itself is the caller-auth adapter (`FinalizedLeases`); this file only
//! maps its answer, so the rule is in one place and can be tested without a chain.

use crate::callerauth::{FinalizedLeases, LeaseView, LeaseViewState};
use crate::layer_fetch::LiveRead;
use crate::tenant::TenantAccount;

/// Maps one finalized-lease read to the fetch's answer, for this Agent and this tenant.
///
/// - `Live`: the lease is Created or Active, its consumer is this tenant, and its provider is
///   this Agent.
/// - `Ended`: no lease, a lease in any later state, or a lease that belongs to another
///   tenant or another provider.
/// - `Unknown`: the read failed or timed out. The fetch then waits (`NotYet`), it does not end
///   the function.
pub fn live_read(
    finalized: Result<Option<LeaseView>, ()>,
    tenant_account: [u8; 32],
    this_provider: [u8; 32],
) -> LiveRead {
    match finalized {
        Err(()) => LiveRead::Unknown,
        Ok(None) => LiveRead::Ended,
        Ok(Some(view)) => {
            let live_state = matches!(view.state, LeaseViewState::Created | LeaseViewState::Active);
            if live_state && view.consumer == tenant_account && view.provider == this_provider {
                LiveRead::Live
            } else {
                LiveRead::Ended
            }
        }
    }
}

/// The finalized-lease read a function's fetch asks for each lease: `(tenant, lease)` to the
/// answer. The fetch calls it on its own blocking thread, never on the Agent's main loop.
pub type LeaseLiveness = std::sync::Arc<dyn Fn(TenantAccount, u64) -> LiveRead + Send + Sync>;

/// How long one finalized-lease read may take before the fetch is told `Unknown`.
pub const LIVENESS_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Builds the sync liveness closure over the async finalized-lease read.
///
/// The closure blocks the calling thread on `handle`, so it must be called from a blocking
/// thread (`spawn_blocking`). Called from inside an async task, tokio refuses the nested
/// `block_on` and panics, which keeps a misuse loud instead of stalling the main loop. A read
/// that errors or runs past `timeout` answers `Unknown`.
pub fn liveness_closure(
    leases: std::sync::Arc<dyn FinalizedLeases>,
    handle: tokio::runtime::Handle,
    this_provider: [u8; 32],
    timeout: std::time::Duration,
) -> LeaseLiveness {
    std::sync::Arc::new(move |tenant: TenantAccount, lease: u64| {
        let read =
            handle.block_on(async { tokio::time::timeout(timeout, leases.lease(lease)).await });
        let finalized = match read {
            Ok(Ok(view)) => Ok(view),
            Ok(Err(_)) | Err(_) => Err(()),
        };
        live_read(finalized, tenant.account(), this_provider)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: [u8; 32] = [1; 32];
    const OTHER: [u8; 32] = [2; 32];
    const THIS_AGENT: [u8; 32] = [3; 32];
    const OTHER_AGENT: [u8; 32] = [4; 32];

    fn view(provider: [u8; 32], consumer: [u8; 32], state: LeaseViewState) -> Option<LeaseView> {
        Some(LeaseView::new(provider, consumer, state))
    }

    #[test]
    fn a_created_or_active_lease_of_this_tenant_on_this_agent_is_live() {
        for state in [LeaseViewState::Created, LeaseViewState::Active] {
            assert_eq!(
                live_read(Ok(view(THIS_AGENT, TENANT, state)), TENANT, THIS_AGENT),
                LiveRead::Live
            );
        }
    }

    #[test]
    fn a_lease_in_any_later_state_is_ended() {
        assert_eq!(
            live_read(
                Ok(view(THIS_AGENT, TENANT, LeaseViewState::Ended)),
                TENANT,
                THIS_AGENT
            ),
            LiveRead::Ended
        );
    }

    #[test]
    fn a_missing_lease_is_ended() {
        assert_eq!(live_read(Ok(None), TENANT, THIS_AGENT), LiveRead::Ended);
    }

    #[test]
    fn another_tenants_lease_is_ended() {
        assert_eq!(
            live_read(
                Ok(view(THIS_AGENT, OTHER, LeaseViewState::Active)),
                TENANT,
                THIS_AGENT
            ),
            LiveRead::Ended
        );
    }

    #[test]
    fn a_lease_assigned_to_another_agent_is_ended() {
        assert_eq!(
            live_read(
                Ok(view(OTHER_AGENT, TENANT, LeaseViewState::Active)),
                TENANT,
                THIS_AGENT
            ),
            LiveRead::Ended
        );
    }

    #[test]
    fn a_failed_read_is_unknown_not_ended() {
        assert_eq!(live_read(Err(()), TENANT, THIS_AGENT), LiveRead::Unknown);
    }

    #[test]
    fn active_stays_true_only_for_the_active_state() {
        assert!(LeaseView::new(THIS_AGENT, TENANT, LeaseViewState::Active).active);
        assert!(!LeaseView::new(THIS_AGENT, TENANT, LeaseViewState::Created).active);
        assert!(!LeaseView::new(THIS_AGENT, TENANT, LeaseViewState::Ended).active);
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;
    use crate::callerauth::CallerAuthError;
    use std::time::Duration;

    const TENANT: [u8; 32] = [1; 32];
    const AGENT: [u8; 32] = [3; 32];

    struct Fixed(Option<LeaseView>);

    #[async_trait::async_trait]
    impl FinalizedLeases for Fixed {
        async fn lease(&self, _: u64) -> Result<Option<LeaseView>, CallerAuthError> {
            Ok(self.0)
        }
    }

    struct Slow;

    #[async_trait::async_trait]
    impl FinalizedLeases for Slow {
        async fn lease(&self, _: u64) -> Result<Option<LeaseView>, CallerAuthError> {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(None)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_closure_reads_on_a_blocking_thread_and_answers_live() {
        let view = LeaseView::new(AGENT, TENANT, LeaseViewState::Active);
        let closure = liveness_closure(
            std::sync::Arc::new(Fixed(Some(view))),
            tokio::runtime::Handle::current(),
            AGENT,
            LIVENESS_READ_TIMEOUT,
        );
        let answer = tokio::task::spawn_blocking(move || {
            closure(TenantAccount::from_committed_lease(TENANT), 9)
        })
        .await
        .expect("join");
        assert_eq!(answer, LiveRead::Live);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_read_past_the_timeout_answers_unknown() {
        let closure = liveness_closure(
            std::sync::Arc::new(Slow),
            tokio::runtime::Handle::current(),
            AGENT,
            Duration::from_millis(50),
        );
        let answer = tokio::task::spawn_blocking(move || {
            closure(TenantAccount::from_committed_lease(TENANT), 9)
        })
        .await
        .expect("join");
        assert_eq!(answer, LiveRead::Unknown);
    }

    /// Called from an async task, the closure refuses to run (tokio's nested block_on panics),
    /// so it can never stall the main loop silently.
    #[tokio::test]
    #[should_panic(expected = "runtime")]
    async fn calling_it_from_an_async_task_panics_loudly() {
        let closure = liveness_closure(
            std::sync::Arc::new(Fixed(None)),
            tokio::runtime::Handle::current(),
            AGENT,
            LIVENESS_READ_TIMEOUT,
        );
        let _ = closure(TenantAccount::from_committed_lease(TENANT), 9);
    }
}
