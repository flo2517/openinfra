//! ADR-064 §4: the Agent's bounded failover across Control Plane endpoints.
//!
//! The pool is pure bookkeeping: it decides which endpoint to try next and
//! records outcomes. It does no I/O and reads no clock of its own (callers
//! pass `now`), so every rule here is unit-testable.
//!
//! Rules:
//! - Endpoints are tried in configured order (ADR-064 §8 Q3: ordered, so an
//!   mTLS session and the join binding stay on one endpoint at a time).
//! - One call to [`EndpointPool::attempt_order`] yields each endpoint at most
//!   once, so a single attempt is bounded by the list length.
//! - An endpoint that fails `QUARANTINE_AFTER_FAILURES` times in a row is
//!   quarantined for an escalating interval (doubling from
//!   `QUARANTINE_BASE`, capped at `QUARANTINE_MAX`). A success clears it.
//! - When every endpoint is quarantined, the pool still returns them all,
//!   soonest-to-recover first: the Agent never stops trying altogether.

use std::time::{Duration, Instant};

/// Consecutive failures before an endpoint is quarantined.
pub const QUARANTINE_AFTER_FAILURES: u32 = 3;
/// First quarantine interval; doubles with each further failure.
pub const QUARANTINE_BASE: Duration = Duration::from_secs(5);
/// Upper bound on any single quarantine interval.
pub const QUARANTINE_MAX: Duration = Duration::from_secs(600);
/// Upper bound on configured endpoints, so the list stays small and bounded.
pub const MAX_CONTROL_PLANE_ENDPOINTS: usize = 8;

#[derive(Debug, Clone)]
struct EndpointState {
    url: String,
    consecutive_failures: u32,
    quarantined_until: Option<Instant>,
}

#[derive(Debug, Clone)]
pub struct EndpointPool {
    endpoints: Vec<EndpointState>,
}

impl EndpointPool {
    pub fn new(urls: &[String]) -> Self {
        Self {
            endpoints: urls
                .iter()
                .map(|url| EndpointState {
                    url: url.clone(),
                    consecutive_failures: 0,
                    quarantined_until: None,
                })
                .collect(),
        }
    }

    pub fn url(&self, index: usize) -> Option<&str> {
        self.endpoints.get(index).map(|state| state.url.as_str())
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// Indices to try, in order, for one attempt. Endpoints not in quarantine
    /// come first in configured order; if all are quarantined, they follow
    /// ordered by when their quarantine ends.
    pub fn attempt_order(&self, now: Instant) -> Vec<usize> {
        let mut available: Vec<usize> = Vec::new();
        let mut quarantined: Vec<(Instant, usize)> = Vec::new();
        for (index, state) in self.endpoints.iter().enumerate() {
            match state.quarantined_until {
                Some(until) if until > now => quarantined.push((until, index)),
                _ => available.push(index),
            }
        }
        quarantined.sort();
        available.extend(quarantined.into_iter().map(|(_, index)| index));
        available
    }

    pub fn record_success(&mut self, index: usize) {
        if let Some(state) = self.endpoints.get_mut(index) {
            state.consecutive_failures = 0;
            state.quarantined_until = None;
        }
    }

    pub fn record_failure(&mut self, index: usize, now: Instant) {
        let Some(state) = self.endpoints.get_mut(index) else {
            return;
        };
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        if state.consecutive_failures >= QUARANTINE_AFTER_FAILURES {
            let excess = state.consecutive_failures - QUARANTINE_AFTER_FAILURES;
            let interval = QUARANTINE_BASE
                .checked_mul(2u32.checked_pow(excess).unwrap_or(u32::MAX))
                .unwrap_or(QUARANTINE_MAX)
                .min(QUARANTINE_MAX);
            state.quarantined_until = Some(now + interval);
        }
    }

    pub fn is_quarantined(&self, index: usize, now: Instant) -> bool {
        matches!(
            self.endpoints.get(index).and_then(|s| s.quarantined_until),
            Some(until) if until > now
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(n: usize) -> EndpointPool {
        let urls: Vec<String> = (0..n).map(|i| format!("https://cp{i}:50051")).collect();
        EndpointPool::new(&urls)
    }

    #[test]
    fn healthy_endpoints_are_tried_in_configured_order() {
        let p = pool(3);
        assert_eq!(p.attempt_order(Instant::now()), vec![0, 1, 2]);
    }

    #[test]
    fn one_failure_does_not_quarantine() {
        let mut p = pool(2);
        let now = Instant::now();
        p.record_failure(0, now);
        assert!(!p.is_quarantined(0, now));
        assert_eq!(p.attempt_order(now), vec![0, 1]);
    }

    #[test]
    fn third_consecutive_failure_quarantines_and_demotes_endpoint() {
        let mut p = pool(2);
        let now = Instant::now();
        for _ in 0..QUARANTINE_AFTER_FAILURES {
            p.record_failure(0, now);
        }
        assert!(p.is_quarantined(0, now));
        assert_eq!(p.attempt_order(now), vec![1, 0]);
    }

    #[test]
    fn quarantine_expires_and_success_clears_it() {
        let mut p = pool(2);
        let now = Instant::now();
        for _ in 0..QUARANTINE_AFTER_FAILURES {
            p.record_failure(0, now);
        }
        let later = now + QUARANTINE_BASE + Duration::from_millis(1);
        assert!(!p.is_quarantined(0, later));
        assert_eq!(p.attempt_order(later), vec![0, 1]);

        p.record_failure(0, later);
        p.record_success(0);
        p.record_failure(0, later);
        p.record_failure(0, later);
        assert!(!p.is_quarantined(0, later), "success must reset the streak");
    }

    #[test]
    fn quarantine_interval_escalates_and_is_capped() {
        let mut p = pool(1);
        let now = Instant::now();
        for _ in 0..QUARANTINE_AFTER_FAILURES {
            p.record_failure(0, now);
        }
        // Third failure: base interval.
        assert!(p.is_quarantined(0, now + QUARANTINE_BASE - Duration::from_millis(1)));
        assert!(!p.is_quarantined(0, now + QUARANTINE_BASE));
        // Many more failures: never beyond the cap.
        for _ in 0..200 {
            p.record_failure(0, now);
        }
        assert!(p.is_quarantined(0, now + QUARANTINE_MAX - Duration::from_millis(1)));
        assert!(!p.is_quarantined(0, now + QUARANTINE_MAX));
    }

    #[test]
    fn when_all_are_quarantined_soonest_recovering_is_tried_first() {
        let mut p = pool(2);
        let now = Instant::now();
        for _ in 0..QUARANTINE_AFTER_FAILURES {
            p.record_failure(0, now);
        }
        let mut later = now;
        // endpoint 1 quarantined later, so it recovers later.
        later += Duration::from_secs(1);
        for _ in 0..QUARANTINE_AFTER_FAILURES {
            p.record_failure(1, later);
        }
        assert_eq!(p.attempt_order(later), vec![0, 1]);
        assert_eq!(p.url(0), Some("https://cp0:50051"));
        assert_eq!(p.url(5), None);
    }

    #[test]
    fn out_of_range_indices_are_ignored() {
        let mut p = pool(1);
        p.record_failure(9, Instant::now());
        p.record_success(9);
        assert!(!p.is_quarantined(9, Instant::now()));
    }
}
