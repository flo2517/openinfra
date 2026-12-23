//! A provider in `verify` or `pull` that cannot reach its chain must say so, loudly and on a
//! cadence, instead of sitting idle (ADR-044 Amendment 2: `pull` is the default, and a fresh
//! install with a wrong chain spec or no reachable boot peer is the likeliest first failure).
//!
//! [`spawn_watchdog`] asks the verifier's readiness gate (synced light client, exact runtime
//! version, lag gate) every [`CHECK_INTERVAL`]. The [`Tracker`] turns those answers into at most
//! one report per [`REPEAT_INTERVAL`]: a `warn!` naming the reason once the chain has been
//! unreachable for [`GRACE`], the same warning again while it stays down, and one `info!` on
//! recovery. A short sync at startup is not reported.

use agent_chain::verifier::ChainVerifier;
use std::{sync::Arc, time::Duration};
use tracing::{info, warn};

/// How often readiness is asked.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(15);
/// How long the chain may be unreachable before the first report (a light client needs a
/// moment to warp-sync).
pub const GRACE: Duration = Duration::from_secs(120);
/// How often the report is repeated while the chain stays unreachable.
pub const REPEAT_INTERVAL: Duration = Duration::from_secs(300);

/// What to tell the operator after one readiness answer.
#[derive(Debug, PartialEq, Eq)]
pub enum Report {
    /// The chain has been unreachable for `down_for`; the reason is the verifier's.
    Unreachable { down_for: Duration, reason: String },
    /// The chain answers again after a report was made.
    Recovered { down_for: Duration },
}

/// The pure state behind the watchdog; `elapsed` is any monotonic clock reading.
#[derive(Debug, Default)]
pub struct Tracker {
    down_since: Option<Duration>,
    last_report: Option<Duration>,
}

impl Tracker {
    pub fn observe(&mut self, elapsed: Duration, readiness: Result<(), String>) -> Option<Report> {
        match readiness {
            Ok(()) => {
                let down_since = self.down_since.take();
                let reported = self.last_report.take().is_some();
                match (down_since, reported) {
                    (Some(since), true) => Some(Report::Recovered {
                        down_for: elapsed.saturating_sub(since),
                    }),
                    _ => None,
                }
            }
            Err(reason) => {
                let since = *self.down_since.get_or_insert(elapsed);
                let down_for = elapsed.saturating_sub(since);
                let due = match self.last_report {
                    None => down_for >= GRACE,
                    Some(last) => elapsed.saturating_sub(last) >= REPEAT_INTERVAL,
                };
                if due {
                    self.last_report = Some(elapsed);
                    Some(Report::Unreachable { down_for, reason })
                } else {
                    None
                }
            }
        }
    }
}

/// The text of an unreachable report: what is wrong, what it costs, what to check.
pub fn unreachable_message(mode: &str, down_for: Duration, reason: &str) -> String {
    format!(
        "chain_mode {mode} but the chain has not been reachable for {}s ({reason}). Until it \
         is, this Agent takes no work from the chain, records no confirmation and signs no \
         usage statement, so it is not paid. Check that chain.chain_spec_path is the spec of \
         the chain you mean, that its boot peers are reachable from this machine, and that the \
         runtime version matches this build.",
        down_for.as_secs()
    )
}

/// Runs for the life of the process.
pub fn spawn_watchdog(verifier: Arc<dyn ChainVerifier>, mode: agent_core::ChainMode) {
    let mode = match mode {
        agent_core::ChainMode::Off => return,
        agent_core::ChainMode::Verify => "verify",
        agent_core::ChainMode::Pull => "pull",
    };
    tokio::spawn(async move {
        let started = tokio::time::Instant::now();
        let mut tracker = Tracker::default();
        loop {
            let readiness = verifier
                .readiness()
                .await
                .map_err(|error| error.to_string());
            match tracker.observe(started.elapsed(), readiness) {
                Some(Report::Unreachable { down_for, reason }) => {
                    warn!("{}", unreachable_message(mode, down_for, &reason));
                    eprintln!("WARNING: {}", unreachable_message(mode, down_for, &reason));
                }
                Some(Report::Recovered { down_for }) => {
                    info!(
                        down_secs = down_for.as_secs(),
                        "the chain is reachable again"
                    );
                }
                None => {}
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }
    fn down() -> Result<(), String> {
        Err("not synced".to_string())
    }

    #[test]
    fn a_short_sync_at_startup_is_not_reported() {
        let mut tracker = Tracker::default();
        assert_eq!(tracker.observe(s(0), down()), None);
        assert_eq!(tracker.observe(s(60), down()), None);
        assert_eq!(tracker.observe(s(90), Ok(())), None);
    }

    #[test]
    fn an_unreachable_chain_is_reported_after_the_grace_and_then_on_a_cadence() {
        let mut tracker = Tracker::default();
        assert_eq!(tracker.observe(s(10), down()), None);
        let first = tracker.observe(s(10 + 120), down());
        assert_eq!(
            first,
            Some(Report::Unreachable {
                down_for: s(120),
                reason: "not synced".into()
            })
        );
        assert_eq!(tracker.observe(s(150), down()), None);
        assert_eq!(tracker.observe(s(130 + 299), down()), None);
        assert!(matches!(
            tracker.observe(s(130 + 300), down()),
            Some(Report::Unreachable { .. })
        ));
    }

    #[test]
    fn recovery_is_said_once_and_only_after_a_report() {
        let mut tracker = Tracker::default();
        tracker.observe(s(0), down());
        assert!(tracker.observe(s(200), down()).is_some());
        assert_eq!(
            tracker.observe(s(230), Ok(())),
            Some(Report::Recovered { down_for: s(230) })
        );
        assert_eq!(tracker.observe(s(245), Ok(())), None);
        // A new outage starts its own grace.
        assert_eq!(tracker.observe(s(260), down()), None);
        assert_eq!(tracker.observe(s(300), down()), None);
        assert!(tracker.observe(s(380), down()).is_some());
    }

    #[test]
    fn the_message_says_what_is_wrong_what_it_costs_and_what_to_check() {
        let message = unreachable_message("pull", s(130), "not synced");
        assert!(message.contains("not been reachable for 130s"));
        assert!(message.contains("not synced"));
        assert!(message.contains("not paid"));
        assert!(message.contains("chain_spec_path"));
    }
}
