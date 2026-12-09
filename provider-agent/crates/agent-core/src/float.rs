//! ADR-046 §2 (issue #230, owner directive 2026-12-09): the Agent's
//! operational-float degraded state.
//!
//! ADR-046 §2's "Operational float": the up-front charge needs free
//! balance, and "the Agent and the validator daemon report a degraded
//! state when it falls below a configured threshold, never failing
//! silently." This module is the STATE half of that report -- a
//! Clone-able, atomically-updated handle in the exact shape
//! [`crate::disconnect::DisconnectState`] already uses for ADR-028's
//! disconnected mode: one writer (agent-cli's float monitor loop, which
//! reads the Agent's free balance from the finalized chain), the degraded
//! flag flipped only on a TRANSITION, so the writer logs the transition
//! exactly once instead of on every reading.
//!
//! Why the state lives here and not in `LocalState`: the condition is
//! re-derived from the chain on every reading (the chain, not a local flag,
//! is the source of truth -- the same principle the restart-rescan submitter
//! follows), a restart re-establishes it within one monitor interval, and a
//! persisted flag would go stale exactly when it matters (an Agent stopped
//! while degraded). Why not the heartbeat: the heartbeat wire format is
//! frozen for this change (no protocol/ edit), and liveness must not depend
//! on a chain read. The LOG half of the report (the loud, named transition
//! lines) lives in agent-cli's monitor.
//!
//! FLOAT, not BOND: this tracks the free balance that prices block space
//! and state (ADR-046). The ADR-036 §1 collateral that gates Verified ->
//! Active (`MinProviderStake`) is a different thing -- and it is DECIDED,
//! not pending: ADR-044 Amendment 1 (#304, accepted + merged) has the
//! Agent place its OWN bond with its own key (#306, merged, implements it).
//! This state says nothing about the bond and must not grow into it.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// The degraded flag flipped: the Agent's free balance crossed the
/// configured threshold. Returned by [`FloatState::record_balance`] exactly
/// on the reading that flips it, so the monitor logs each transition once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatTransition {
    /// The balance fell BELOW the threshold: the Agent is DEGRADED -- its
    /// next duty submission (confirmations, abandonment, key publication)
    /// may be refused at validation for lack of up-front float.
    Below,
    /// The balance recovered to (or above) the threshold: the degraded
    /// state is cleared.
    Recovered,
}

#[derive(Debug, Default)]
struct Inner {
    /// false = not degraded (the initial state: "not yet read" and "healthy"
    /// read the same until the first successful reading -- the first reading
    /// BELOW the threshold is then a transition, so an unfunded Agent reports
    /// immediately instead of waiting for a crossing).
    degraded: AtomicBool,
    /// The last successfully-read free balance (0 before the first reading;
    /// observability only -- the chain is the source of truth).
    last_free_balance: AtomicU64,
    /// 0 means "not currently degraded". Otherwise the unix-seconds
    /// timestamp of the reading that tripped the degraded state -- carried
    /// for observability only, exactly like DisconnectState's
    /// `disconnected_since_unix`.
    degraded_since_unix: AtomicU64,
    /// Successful readings so far (observability).
    readings: AtomicU64,
}

/// A cheap, `Clone`-able, `Send + Sync` handle onto one Agent process's
/// operational-float status. Every clone shares the same underlying
/// counters (`Arc` internally) -- there is exactly one true state per
/// process, matching [`crate::disconnect::DisconnectState`]'s design.
#[derive(Debug, Clone, Default)]
pub struct FloatState {
    inner: Arc<Inner>,
}

impl FloatState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one successful free-balance reading against the configured
    /// threshold (ADR-046 §2's "falls below a configured threshold": the
    /// comparison is strict -- a balance EQUAL to the threshold is healthy).
    /// Returns the transition when the degraded flag flips
    /// ([`FloatTransition::Below`] / [`FloatTransition::Recovered`]), `None`
    /// when it does not -- so the caller logs each transition exactly once.
    pub fn record_balance(&self, free_balance: u64, threshold: u64) -> Option<FloatTransition> {
        self.inner
            .last_free_balance
            .store(free_balance, Ordering::SeqCst);
        self.inner.readings.fetch_add(1, Ordering::SeqCst);
        let below = free_balance < threshold;
        let was_degraded = self.inner.degraded.swap(below, Ordering::SeqCst);
        if below == was_degraded {
            return None;
        }
        if below {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            self.inner.degraded_since_unix.store(now, Ordering::SeqCst);
            Some(FloatTransition::Below)
        } else {
            self.inner.degraded_since_unix.store(0, Ordering::SeqCst);
            Some(FloatTransition::Recovered)
        }
    }

    /// Whether the Agent is currently in the degraded state (false before
    /// the first successful reading).
    pub fn degraded(&self) -> bool {
        self.inner.degraded.load(Ordering::SeqCst)
    }

    /// The last successfully-read free balance (0 before the first
    /// reading). Observability only.
    pub fn last_free_balance(&self) -> u64 {
        self.inner.last_free_balance.load(Ordering::SeqCst)
    }

    /// The unix-seconds timestamp of the reading that tripped the degraded
    /// state; 0 when not currently degraded. Observability only.
    pub fn degraded_since_unix(&self) -> u64 {
        self.inner.degraded_since_unix.load(Ordering::SeqCst)
    }

    /// Successful readings so far. Observability only.
    pub fn readings(&self) -> u64 {
        self.inner.readings.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_reading_below_the_threshold_is_a_transition() {
        // An unfunded (or under-funded) Agent must report immediately: the
        // initial flag is "not degraded", so the first reading below the
        // threshold IS the crossing.
        let state = FloatState::new();
        assert!(!state.degraded(), "a fresh state is not degraded");
        assert_eq!(
            state.record_balance(5, 20),
            Some(FloatTransition::Below),
            "the first reading below the threshold trips the transition"
        );
        assert!(state.degraded());
        assert_eq!(state.last_free_balance(), 5);
        assert_ne!(state.degraded_since_unix(), 0, "the trip is timestamped");
    }

    #[test]
    fn a_reading_at_or_above_the_threshold_is_healthy() {
        let state = FloatState::new();
        // Strictly below (ADR-046 §2's "falls below"): equal is healthy.
        assert_eq!(state.record_balance(20, 20), None);
        assert!(!state.degraded());
        assert_eq!(state.record_balance(100, 20), None);
        assert!(!state.degraded());
        assert_eq!(state.readings(), 2);
    }

    #[test]
    fn repeated_readings_on_one_side_report_nothing() {
        let state = FloatState::new();
        assert_eq!(state.record_balance(5, 20), Some(FloatTransition::Below));
        // Still below: the flag does not flip, so no repeat transition
        // (the monitor logs the transition once, not every reading).
        assert_eq!(state.record_balance(4, 20), None);
        assert_eq!(state.record_balance(0, 20), None);
        assert!(state.degraded());
    }

    #[test]
    fn recovery_clears_the_state_and_re_crossing_reports_again() {
        let state = FloatState::new();
        assert_eq!(state.record_balance(5, 20), Some(FloatTransition::Below));
        assert_eq!(
            state.record_balance(25, 20),
            Some(FloatTransition::Recovered)
        );
        assert!(!state.degraded());
        assert_eq!(state.degraded_since_unix(), 0, "recovery clears the stamp");
        // A later drop is a fresh transition (never a one-shot).
        assert_eq!(state.record_balance(1, 20), Some(FloatTransition::Below));
        assert!(state.degraded());
    }

    #[test]
    fn clones_share_one_state() {
        let state = FloatState::new();
        let clone = state.clone();
        assert_eq!(clone.record_balance(5, 20), Some(FloatTransition::Below));
        assert!(
            state.degraded(),
            "the clone shares the same underlying state"
        );
        assert_eq!(state.last_free_balance(), 5);
    }
}
