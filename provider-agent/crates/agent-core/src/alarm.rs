//! Tenant alarm rules and their local evaluation, ADR-053 §6 (Refs #343).
//!
//! Rules come from the tenant's committed spec and are bounded: a fixed maximum
//! number of rules per workload, a fixed window, and a fixed set of operators.
//! There is no user-supplied code. The evaluator is pure: it takes sample values
//! and returns transition events. It makes no Control Plane call and never
//! restarts or reschedules a workload, as ADR-053 §6 requires.
//!
//! Semantics: a rule **fires** when every one of the last `window` samples of its
//! metric breaches the threshold. It **resolves** when a sample no longer breaches
//! it. Only transitions produce events, so a steady state is silent.
//!
//! Not in this slice: metric collection (#146), signing and encryption of the
//! events (done in agent-chain's observation_seal), and sink delivery.

use std::collections::VecDeque;
use std::fmt;

pub const MAX_RULES_PER_WORKLOAD: usize = 8;
pub const MAX_WINDOW_SAMPLES: usize = 256;
pub const MAX_RULE_NAME_BYTES: usize = 64;

/// Comparison of a sample against the threshold. Integer only, so there is no
/// float rounding in an alarm decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    GreaterThan,
    GreaterOrEqual,
    LessThan,
    LessOrEqual,
}

impl Operator {
    fn breaches(self, value: i64, threshold: i64) -> bool {
        match self {
            Operator::GreaterThan => value > threshold,
            Operator::GreaterOrEqual => value >= threshold,
            Operator::LessThan => value < threshold,
            Operator::LessOrEqual => value <= threshold,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmRule {
    pub name: String,
    pub metric: String,
    pub operator: Operator,
    pub threshold: i64,
    pub window_samples: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmState {
    Firing,
    Resolved,
}

/// A state transition for one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmEvent {
    pub rule: String,
    pub state: AlarmState,
    pub at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlarmError {
    TooManyRules { count: usize, max: usize },
    EmptyRuleName,
    RuleNameTooLong { len: usize, max: usize },
    DuplicateRuleName(String),
    EmptyMetricName,
    WindowOutOfRange { window: usize, max: usize },
}

impl fmt::Display for AlarmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AlarmError::TooManyRules { count, max } => {
                write!(f, "{count} alarm rules exceed the limit of {max}")
            }
            AlarmError::EmptyRuleName => write!(f, "alarm rule name must not be empty"),
            AlarmError::RuleNameTooLong { len, max } => {
                write!(f, "alarm rule name of {len} bytes exceeds {max}")
            }
            AlarmError::DuplicateRuleName(name) => write!(f, "duplicate alarm rule name {name:?}"),
            AlarmError::EmptyMetricName => write!(f, "alarm rule metric must not be empty"),
            AlarmError::WindowOutOfRange { window, max } => {
                write!(f, "window of {window} samples must be between 1 and {max}")
            }
        }
    }
}

impl std::error::Error for AlarmError {}

struct RuleState {
    rule: AlarmRule,
    recent: VecDeque<bool>,
    firing: bool,
}

/// Evaluates one workload's alarm rules.
pub struct AlarmEvaluator {
    rules: Vec<RuleState>,
}

impl AlarmEvaluator {
    /// Validates the rules against the fixed bounds and builds the evaluator.
    pub fn new(rules: Vec<AlarmRule>) -> Result<Self, AlarmError> {
        if rules.len() > MAX_RULES_PER_WORKLOAD {
            return Err(AlarmError::TooManyRules {
                count: rules.len(),
                max: MAX_RULES_PER_WORKLOAD,
            });
        }
        let mut seen: Vec<&str> = Vec::with_capacity(rules.len());
        for rule in &rules {
            if rule.name.is_empty() {
                return Err(AlarmError::EmptyRuleName);
            }
            if rule.name.len() > MAX_RULE_NAME_BYTES {
                return Err(AlarmError::RuleNameTooLong {
                    len: rule.name.len(),
                    max: MAX_RULE_NAME_BYTES,
                });
            }
            if seen.contains(&rule.name.as_str()) {
                return Err(AlarmError::DuplicateRuleName(rule.name.clone()));
            }
            seen.push(&rule.name);
            if rule.metric.is_empty() {
                return Err(AlarmError::EmptyMetricName);
            }
            if rule.window_samples == 0 || rule.window_samples > MAX_WINDOW_SAMPLES {
                return Err(AlarmError::WindowOutOfRange {
                    window: rule.window_samples,
                    max: MAX_WINDOW_SAMPLES,
                });
            }
        }
        Ok(Self {
            rules: rules
                .into_iter()
                .map(|rule| RuleState {
                    recent: VecDeque::with_capacity(rule.window_samples),
                    rule,
                    firing: false,
                })
                .collect(),
        })
    }

    /// Records one sample of `metric` and returns the transitions it caused.
    /// Samples of metrics no rule watches are ignored.
    pub fn observe(&mut self, metric: &str, value: i64, at_ms: u64) -> Vec<AlarmEvent> {
        let mut events = Vec::new();
        for state in self.rules.iter_mut().filter(|s| s.rule.metric == metric) {
            let breach = state.rule.operator.breaches(value, state.rule.threshold);
            if state.recent.len() == state.rule.window_samples {
                state.recent.pop_front();
            }
            state.recent.push_back(breach);

            let full = state.recent.len() == state.rule.window_samples;
            let all_breach = full && state.recent.iter().all(|b| *b);
            if all_breach && !state.firing {
                state.firing = true;
                events.push(AlarmEvent {
                    rule: state.rule.name.clone(),
                    state: AlarmState::Firing,
                    at_ms,
                });
            } else if !breach && state.firing {
                state.firing = false;
                events.push(AlarmEvent {
                    rule: state.rule.name.clone(),
                    state: AlarmState::Resolved,
                    at_ms,
                });
            }
        }
        events
    }

    /// Whether the named rule is currently firing.
    pub fn is_firing(&self, rule: &str) -> bool {
        self.rules.iter().any(|s| s.rule.name == rule && s.firing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, operator: Operator, threshold: i64, window: usize) -> AlarmRule {
        AlarmRule {
            name: name.to_string(),
            metric: "cpu_percent".to_string(),
            operator,
            threshold,
            window_samples: window,
        }
    }

    #[test]
    fn rejects_too_many_rules() {
        let rules = (0..=MAX_RULES_PER_WORKLOAD)
            .map(|i| rule(&format!("r{i}"), Operator::GreaterThan, 0, 1))
            .collect();
        assert_eq!(
            AlarmEvaluator::new(rules).err(),
            Some(AlarmError::TooManyRules {
                count: MAX_RULES_PER_WORKLOAD + 1,
                max: MAX_RULES_PER_WORKLOAD
            })
        );
    }

    #[test]
    fn rejects_bad_names_metrics_and_windows() {
        assert!(matches!(
            AlarmEvaluator::new(vec![rule("", Operator::GreaterThan, 0, 1)]),
            Err(AlarmError::EmptyRuleName)
        ));
        assert!(matches!(
            AlarmEvaluator::new(vec![rule(&"x".repeat(65), Operator::GreaterThan, 0, 1)]),
            Err(AlarmError::RuleNameTooLong { .. })
        ));
        assert!(matches!(
            AlarmEvaluator::new(vec![
                rule("same", Operator::GreaterThan, 0, 1),
                rule("same", Operator::LessThan, 0, 1)
            ]),
            Err(AlarmError::DuplicateRuleName(_))
        ));
        let mut no_metric = rule("m", Operator::GreaterThan, 0, 1);
        no_metric.metric.clear();
        assert_eq!(
            AlarmEvaluator::new(vec![no_metric]).err(),
            Some(AlarmError::EmptyMetricName)
        );
        assert!(matches!(
            AlarmEvaluator::new(vec![rule("w", Operator::GreaterThan, 0, 0)]),
            Err(AlarmError::WindowOutOfRange { window: 0, .. })
        ));
        assert!(matches!(
            AlarmEvaluator::new(vec![rule(
                "w",
                Operator::GreaterThan,
                0,
                MAX_WINDOW_SAMPLES + 1
            )]),
            Err(AlarmError::WindowOutOfRange { .. })
        ));
    }

    #[test]
    fn fires_only_after_a_full_window_of_breaches() {
        let mut eval =
            AlarmEvaluator::new(vec![rule("high", Operator::GreaterThan, 80, 3)]).unwrap();
        assert!(eval.observe("cpu_percent", 90, 1).is_empty());
        assert!(eval.observe("cpu_percent", 95, 2).is_empty());
        assert!(!eval.is_firing("high"));
        let events = eval.observe("cpu_percent", 91, 3);
        assert_eq!(
            events,
            vec![AlarmEvent {
                rule: "high".into(),
                state: AlarmState::Firing,
                at_ms: 3
            }]
        );
        assert!(eval.is_firing("high"));
    }

    #[test]
    fn one_good_sample_inside_the_window_prevents_firing() {
        let mut eval =
            AlarmEvaluator::new(vec![rule("high", Operator::GreaterThan, 80, 3)]).unwrap();
        eval.observe("cpu_percent", 90, 1);
        eval.observe("cpu_percent", 10, 2);
        assert!(eval.observe("cpu_percent", 90, 3).is_empty());
        assert!(!eval.is_firing("high"));
    }

    #[test]
    fn steady_breach_is_silent_after_firing_and_resolves_once() {
        let mut eval =
            AlarmEvaluator::new(vec![rule("high", Operator::GreaterThan, 80, 2)]).unwrap();
        eval.observe("cpu_percent", 90, 1);
        assert_eq!(eval.observe("cpu_percent", 90, 2).len(), 1);
        assert!(eval.observe("cpu_percent", 95, 3).is_empty());
        assert!(eval.observe("cpu_percent", 99, 4).is_empty());
        let resolved = eval.observe("cpu_percent", 10, 5);
        assert_eq!(
            resolved,
            vec![AlarmEvent {
                rule: "high".into(),
                state: AlarmState::Resolved,
                at_ms: 5
            }]
        );
        assert!(!eval.is_firing("high"));
        assert!(eval.observe("cpu_percent", 10, 6).is_empty());
    }

    #[test]
    fn samples_of_other_metrics_are_ignored() {
        let mut eval =
            AlarmEvaluator::new(vec![rule("high", Operator::GreaterThan, 80, 1)]).unwrap();
        assert!(eval.observe("memory_bytes", 1_000_000, 1).is_empty());
        assert!(!eval.is_firing("high"));
    }

    #[test]
    fn each_operator_compares_in_the_right_direction() {
        let cases = [
            (Operator::GreaterThan, 10, false),
            (Operator::GreaterOrEqual, 10, true),
            (Operator::LessThan, 10, false),
            (Operator::LessOrEqual, 10, true),
        ];
        for (op, value, expect_firing) in cases {
            let mut eval = AlarmEvaluator::new(vec![rule("r", op, 10, 1)]).unwrap();
            eval.observe("cpu_percent", value, 1);
            assert_eq!(eval.is_firing("r"), expect_firing, "{op:?} at {value}");
        }
        let mut less = AlarmEvaluator::new(vec![rule("low", Operator::LessThan, 10, 1)]).unwrap();
        less.observe("cpu_percent", 9, 1);
        assert!(less.is_firing("low"));
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        let mut eval =
            AlarmEvaluator::new(vec![rule("min", Operator::LessThan, i64::MIN, 1)]).unwrap();
        assert!(eval.observe("cpu_percent", i64::MIN, 1).is_empty());
        let mut eval =
            AlarmEvaluator::new(vec![rule("max", Operator::GreaterThan, i64::MAX, 1)]).unwrap();
        assert!(eval.observe("cpu_percent", i64::MAX, 1).is_empty());
    }
}
