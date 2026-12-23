//! ADR-077: what a finalized-lease read says about a function's lease, for the layer fetch's
//! `LiveRead`. The read itself is the caller-auth adapter (`FinalizedLeaseWindows`); this file
//! only maps its answer, so the rule is in one place and can be tested without a chain.

use crate::callerauth::{CallerAuthError, LeaseView, LeaseViewState};
use crate::layer_fetch::LiveRead;
use crate::tenant::TenantAccount;

/// One finalized-lease read, with the finalized head number it was checked against. A lease is
/// live only while `head` is below `ends_at` (the chain refuses to start a lease at or after its
/// end, ADR-045 Amendment 2), so both numbers must come from the same answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseWindow {
    pub view: LeaseView,
    pub ends_at: u32,
    pub head: u64,
}

/// One finalized-lease read: the finalized head it was checked at, and the lease if one is
/// finalized there. `lease` is `(view, ends_at)`. The head is always reported, even when no lease
/// is found, so a lagging node's "not found" can be told apart from a lease that is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseRead {
    pub head: u64,
    pub lease: Option<(LeaseView, u32)>,
}

/// The finalized-lease read a function's fetch needs.
#[async_trait::async_trait]
pub trait FinalizedLeaseWindows: Send + Sync {
    async fn lease_read(&self, lease_id: u64) -> Result<LeaseRead, CallerAuthError>;
}

/// Maps one finalized-lease read to the fetch's answer, for this Agent and this tenant.
///
/// - `Live`: the lease is Created or Active, its consumer is this tenant, its provider is this
///   Agent, and the finalized head is still before the lease's end.
/// - `Ended`: no lease, a lease in any later state, a lease that belongs to another tenant or
///   another provider, or a head at or past the lease's end.
/// - `Unknown`: the read failed or timed out. The fetch then waits (`NotYet`), it does not end
///   the function.
pub fn live_read(
    finalized: Result<Option<LeaseWindow>, ()>,
    tenant_account: [u8; 32],
    this_provider: [u8; 32],
) -> LiveRead {
    match finalized {
        Err(()) => LiveRead::Unknown,
        Ok(None) => LiveRead::Ended,
        Ok(Some(window)) => {
            let view = window.view;
            let live_state = matches!(view.state, LeaseViewState::Created | LeaseViewState::Active);
            let before_end = window.head < u64::from(window.ends_at);
            if live_state
                && before_end
                && view.consumer == tenant_account
                && view.provider == this_provider
            {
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
/// The read is spawned on `handle`, and the caller waits for its answer on a plain channel,
/// with `timeout` applied to the read. Whatever goes wrong answers `Unknown`: a timeout, an
/// error, or a task that died before it sent. The closure never panics, from a blocking thread
/// or from an async task, and it does not depend on the thread it runs on.
///
/// LS7: a read that cannot be answered in time is `Unknown`, and the fetch waits (`NotYet`).
/// Until a read answers, the function is not ended, so a lease whose end has passed while the
/// view is blocked stays live for the fetch. Only an answer that says `Ended` ends it.
///
/// Called from an async task, the closure blocks that worker thread for up to `timeout` while it
/// waits. The fetch runs on a blocking thread, so the closure is meant for that use.
pub fn liveness_closure(
    leases: std::sync::Arc<dyn FinalizedLeaseWindows>,
    handle: tokio::runtime::Handle,
    this_provider: [u8; 32],
    timeout: std::time::Duration,
) -> LeaseLiveness {
    // LS6: the highest finalized head this closure has seen. A read that answers with an older
    // head (a lagging node) is checked against this one, so a lease that ended is not made live
    // again by a stale answer.
    let highest_head = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    std::sync::Arc::new(move |tenant: TenantAccount, lease: u64| {
        let (sender, receiver) = std::sync::mpsc::channel();
        let leases = std::sync::Arc::clone(&leases);
        // The task applies the timeout itself, so an abandoned read ends with the timeout.
        // The receiver's own timeout is a backstop with a small margin for the task to report.
        handle.spawn(async move {
            let read = tokio::time::timeout(timeout, leases.lease_read(lease)).await;
            let finalized = match read {
                Ok(Ok(read)) => Ok(read),
                Ok(Err(_)) | Err(_) => Err(()),
            };
            // A dropped receiver means the caller gave up; nothing to do.
            let _ = sender.send(finalized);
        });
        let finalized = match receiver.recv_timeout(timeout + LIVENESS_BACKSTOP_MARGIN) {
            Ok(Ok(read)) => {
                // LS8: an answer from a head below the highest one seen is not judged on its
                // own state (a lagging node may say a lease is Ended, or not known at all). It
                // is Unknown, so the fetch waits and asks again.
                let seen = highest_head.fetch_max(read.head, std::sync::atomic::Ordering::SeqCst);
                if read.head < seen {
                    Err(())
                } else {
                    Ok(read.lease.map(|(view, ends_at)| LeaseWindow {
                        view,
                        ends_at,
                        head: read.head,
                    }))
                }
            }
            Ok(Err(())) | Err(_) => Err(()),
        };
        live_read(finalized, tenant.account(), this_provider)
    })
}

/// How much longer than the read's own timeout the caller waits before it gives up.
const LIVENESS_BACKSTOP_MARGIN: std::time::Duration = std::time::Duration::from_millis(500);

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: [u8; 32] = [1; 32];
    const OTHER: [u8; 32] = [2; 32];
    const THIS_AGENT: [u8; 32] = [3; 32];
    const OTHER_AGENT: [u8; 32] = [4; 32];
    const END: u32 = 1000;

    fn window(
        provider: [u8; 32],
        consumer: [u8; 32],
        state: LeaseViewState,
        head: u64,
    ) -> Option<LeaseWindow> {
        Some(LeaseWindow {
            view: LeaseView::new(provider, consumer, state),
            ends_at: END,
            head,
        })
    }

    #[test]
    fn a_created_or_active_lease_of_this_tenant_on_this_agent_is_live() {
        for state in [LeaseViewState::Created, LeaseViewState::Active] {
            assert_eq!(
                live_read(
                    Ok(window(THIS_AGENT, TENANT, state, END as u64 - 1)),
                    TENANT,
                    THIS_AGENT
                ),
                LiveRead::Live
            );
        }
    }

    #[test]
    fn a_head_at_or_past_the_lease_end_is_ended() {
        for head in [END as u64, END as u64 + 1] {
            assert_eq!(
                live_read(
                    Ok(window(THIS_AGENT, TENANT, LeaseViewState::Active, head)),
                    TENANT,
                    THIS_AGENT
                ),
                LiveRead::Ended
            );
        }
    }

    #[test]
    fn a_lease_in_any_later_state_is_ended() {
        assert_eq!(
            live_read(
                Ok(window(
                    THIS_AGENT,
                    TENANT,
                    LeaseViewState::Ended,
                    END as u64 - 1
                )),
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
                Ok(window(
                    THIS_AGENT,
                    OTHER,
                    LeaseViewState::Active,
                    END as u64 - 1
                )),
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
                Ok(window(
                    OTHER_AGENT,
                    TENANT,
                    LeaseViewState::Active,
                    END as u64 - 1
                )),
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
    use std::time::Duration;

    const TENANT: [u8; 32] = [1; 32];
    const AGENT: [u8; 32] = [3; 32];

    struct Fixed(LeaseRead);

    #[async_trait::async_trait]
    impl FinalizedLeaseWindows for Fixed {
        async fn lease_read(&self, _: u64) -> Result<LeaseRead, CallerAuthError> {
            Ok(self.0)
        }
    }

    struct Slow;

    #[async_trait::async_trait]
    impl FinalizedLeaseWindows for Slow {
        async fn lease_read(&self, _: u64) -> Result<LeaseRead, CallerAuthError> {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(LeaseRead {
                head: 0,
                lease: None,
            })
        }
    }

    struct Sequence(std::sync::Mutex<std::collections::VecDeque<LeaseRead>>);

    #[async_trait::async_trait]
    impl FinalizedLeaseWindows for Sequence {
        async fn lease_read(&self, _: u64) -> Result<LeaseRead, CallerAuthError> {
            Ok(self.0.lock().unwrap().pop_front().expect("a read"))
        }
    }

    fn tenant() -> TenantAccount {
        TenantAccount::from_committed_lease(TENANT)
    }

    fn read(state: LeaseViewState, head: u64, ends_at: u32) -> LeaseRead {
        LeaseRead {
            head,
            lease: Some((LeaseView::new(AGENT, TENANT, state), ends_at)),
        }
    }

    fn closure_over(reads: Vec<LeaseRead>, timeout: Duration) -> LeaseLiveness {
        liveness_closure(
            std::sync::Arc::new(Sequence(std::sync::Mutex::new(reads.into_iter().collect()))),
            tokio::runtime::Handle::current(),
            AGENT,
            timeout,
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn from_a_blocking_thread_it_returns_the_real_answer() {
        let closure = liveness_closure(
            std::sync::Arc::new(Fixed(read(LeaseViewState::Active, 900, 1000))),
            tokio::runtime::Handle::current(),
            AGENT,
            LIVENESS_READ_TIMEOUT,
        );
        let answer = tokio::task::spawn_blocking(move || closure(tenant(), 9))
            .await
            .expect("join");
        assert_eq!(answer, LiveRead::Live);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn from_an_async_task_it_does_not_panic_and_answers() {
        let closure = liveness_closure(
            std::sync::Arc::new(Fixed(read(LeaseViewState::Created, 900, 1000))),
            tokio::runtime::Handle::current(),
            AGENT,
            LIVENESS_READ_TIMEOUT,
        );
        assert_eq!(closure(tenant(), 9), LiveRead::Live);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stale_head_cannot_make_an_ended_lease_live_again() {
        // LS6: the second answer is from an older head, so it is not judged on its own state.
        // LS8: it is Unknown (the fetch waits), not Live and not Ended.
        let closure = closure_over(
            vec![
                read(LeaseViewState::Active, 1001, 1000),
                read(LeaseViewState::Active, 500, 1000),
            ],
            LIVENESS_READ_TIMEOUT,
        );
        assert_eq!(closure(tenant(), 9), LiveRead::Ended);
        assert_eq!(closure(tenant(), 9), LiveRead::Unknown);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lagging_node_that_does_not_know_the_lease_is_unknown_not_ended() {
        // LS8: "not found" at a head below the highest seen says nothing about the lease.
        let closure = closure_over(
            vec![
                read(LeaseViewState::Active, 950, 1000),
                LeaseRead {
                    head: 940,
                    lease: None,
                },
            ],
            LIVENESS_READ_TIMEOUT,
        );
        assert_eq!(closure(tenant(), 9), LiveRead::Live);
        assert_eq!(closure(tenant(), 9), LiveRead::Unknown);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_read_past_the_timeout_answers_unknown() {
        let closure = liveness_closure(
            std::sync::Arc::new(Slow),
            tokio::runtime::Handle::current(),
            AGENT,
            Duration::from_millis(50),
        );
        let answer = tokio::task::spawn_blocking(move || closure(tenant(), 9))
            .await
            .expect("join");
        assert_eq!(answer, LiveRead::Unknown);
    }
}
