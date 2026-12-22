//! ADR-077: what a finalized-lease read says about a function's lease, for the layer fetch's
//! `LiveRead`. The read itself is the caller-auth adapter (`FinalizedLeases`); this file only
//! maps its answer, so the rule is in one place and can be tested without a chain.

use crate::callerauth::{LeaseView, LeaseViewState};
use crate::layer_fetch::LiveRead;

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
