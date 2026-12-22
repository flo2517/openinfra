//! Tenant-facing metric samples and alarm events, ADR-053 §5-§6 (Refs #343).
//!
//! A metric sample and an alarm transition are both written as records on the
//! [`Stream::Metrics`] stream of the lease buffer. From there they take the same
//! path as logs: the bounded buffer, the per-stream sequence, the gap records,
//! then sealing and signing in agent-chain's `observation_seal`.
//!
//! [`MetricPipeline`] feeds each sample to the alarm evaluator and records every
//! transition it causes, so an alarm event is always preceded by the sample that
//! caused it. The pipeline takes the values as given. It does not read container
//! counters and does not touch usage metering (`usage_summary`), which stays a
//! billing path under ADR-029.
//!
//! Payload layout (v1, little-endian):
//!
//! - sample: `1 | name_len u8 | name | value i64 | at_ms u64`
//! - alarm:  `2 | name_len u8 | rule name | state u8 (0 firing, 1 resolved) | at_ms u64`

use crate::alarm::{AlarmEvaluator, AlarmEvent, AlarmState, MAX_RULE_NAME_BYTES};
use crate::observation::{LeaseBuffer, ObservationError, Record, Stream};
use std::fmt;

const KIND_SAMPLE: u8 = 1;
const KIND_ALARM: u8 = 2;

/// One record on the metrics stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricRecord {
    Sample {
        metric: String,
        value: i64,
        at_ms: u64,
    },
    Alarm(AlarmEvent),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricRecordError {
    NameEmpty,
    NameTooLong { len: usize, max: usize },
    Truncated,
    UnknownKind(u8),
    UnknownState(u8),
    NameNotUtf8,
    TrailingBytes,
}

impl fmt::Display for MetricRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetricRecordError::NameEmpty => write!(f, "metric name must not be empty"),
            MetricRecordError::NameTooLong { len, max } => {
                write!(f, "metric name of {len} bytes exceeds {max}")
            }
            MetricRecordError::Truncated => write!(f, "truncated metric record"),
            MetricRecordError::UnknownKind(kind) => write!(f, "unknown metric record kind {kind}"),
            MetricRecordError::UnknownState(state) => write!(f, "unknown alarm state {state}"),
            MetricRecordError::NameNotUtf8 => write!(f, "metric name is not UTF-8"),
            MetricRecordError::TrailingBytes => write!(f, "trailing bytes after metric record"),
        }
    }
}

impl std::error::Error for MetricRecordError {}

fn check_name(name: &str) -> Result<(), MetricRecordError> {
    if name.is_empty() {
        return Err(MetricRecordError::NameEmpty);
    }
    if name.len() > MAX_RULE_NAME_BYTES {
        return Err(MetricRecordError::NameTooLong {
            len: name.len(),
            max: MAX_RULE_NAME_BYTES,
        });
    }
    Ok(())
}

impl MetricRecord {
    /// The time the record refers to, used as its receive time in the buffer.
    pub fn at_ms(&self) -> u64 {
        match self {
            MetricRecord::Sample { at_ms, .. } => *at_ms,
            MetricRecord::Alarm(event) => event.at_ms,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, MetricRecordError> {
        let mut out = Vec::new();
        match self {
            MetricRecord::Sample {
                metric,
                value,
                at_ms,
            } => {
                check_name(metric)?;
                out.push(KIND_SAMPLE);
                out.push(metric.len() as u8);
                out.extend_from_slice(metric.as_bytes());
                out.extend_from_slice(&value.to_le_bytes());
                out.extend_from_slice(&at_ms.to_le_bytes());
            }
            MetricRecord::Alarm(event) => {
                check_name(&event.rule)?;
                out.push(KIND_ALARM);
                out.push(event.rule.len() as u8);
                out.extend_from_slice(event.rule.as_bytes());
                out.push(match event.state {
                    AlarmState::Firing => 0,
                    AlarmState::Resolved => 1,
                });
                out.extend_from_slice(&event.at_ms.to_le_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MetricRecordError> {
        let mut reader = Reader { bytes, pos: 0 };
        let kind = reader.u8()?;
        let name_len = reader.u8()? as usize;
        let name = std::str::from_utf8(reader.take(name_len)?)
            .map_err(|_| MetricRecordError::NameNotUtf8)?
            .to_owned();
        check_name(&name)?;
        let record = match kind {
            KIND_SAMPLE => {
                let value = i64::from_le_bytes(reader.array()?);
                let at_ms = u64::from_le_bytes(reader.array()?);
                MetricRecord::Sample {
                    metric: name,
                    value,
                    at_ms,
                }
            }
            KIND_ALARM => {
                let state = match reader.u8()? {
                    0 => AlarmState::Firing,
                    1 => AlarmState::Resolved,
                    other => return Err(MetricRecordError::UnknownState(other)),
                };
                let at_ms = u64::from_le_bytes(reader.array()?);
                MetricRecord::Alarm(AlarmEvent {
                    rule: name,
                    state,
                    at_ms,
                })
            }
            other => return Err(MetricRecordError::UnknownKind(other)),
        };
        if reader.pos != bytes.len() {
            return Err(MetricRecordError::TrailingBytes);
        }
        Ok(record)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MetricRecordError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(MetricRecordError::Truncated)?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, MetricRecordError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], MetricRecordError> {
        self.take(N)?
            .try_into()
            .map_err(|_| MetricRecordError::Truncated)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    Record(MetricRecordError),
    Buffer(ObservationError),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PipelineError::Record(error) => write!(f, "metric record: {error}"),
            PipelineError::Buffer(error) => write!(f, "observation buffer: {error}"),
        }
    }
}

impl std::error::Error for PipelineError {}

/// Records samples and alarm transitions into one lease's metrics stream.
pub struct MetricPipeline {
    buffer: LeaseBuffer,
    alarms: AlarmEvaluator,
}

impl MetricPipeline {
    pub fn new(buffer: LeaseBuffer, alarms: AlarmEvaluator) -> Self {
        Self { buffer, alarms }
    }

    /// Records one sample, then any alarm transitions it causes. Returns the
    /// transitions. A refused record is an error, and the buffer has already
    /// accounted for it as a gap.
    pub fn record_sample(
        &mut self,
        metric: &str,
        value: i64,
        at_ms: u64,
    ) -> Result<Vec<AlarmEvent>, PipelineError> {
        self.push(MetricRecord::Sample {
            metric: metric.to_owned(),
            value,
            at_ms,
        })?;
        let events = self.alarms.observe(metric, value, at_ms);
        for event in &events {
            self.push(MetricRecord::Alarm(event.clone()))?;
        }
        Ok(events)
    }

    pub fn is_firing(&self, rule: &str) -> bool {
        self.alarms.is_firing(rule)
    }

    /// Removes and returns the buffered metric records, oldest first.
    pub fn take_records(&mut self) -> Vec<Record> {
        self.buffer.take_records()
    }

    /// Removes and returns the gap records, for every stream in the buffer.
    pub fn take_gaps(&mut self) -> Vec<crate::observation::GapRecord> {
        self.buffer.take_gaps()
    }

    fn push(&mut self, record: MetricRecord) -> Result<u64, PipelineError> {
        let at_ms = record.at_ms();
        let payload = record.encode().map_err(PipelineError::Record)?;
        self.buffer
            .push(Stream::Metrics, at_ms, payload)
            .map_err(PipelineError::Buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alarm::{AlarmRule, Operator};
    use crate::observation::BufferLimits;

    fn buffer() -> LeaseBuffer {
        LeaseBuffer::new(
            "lease-a",
            BufferLimits {
                max_bytes: 4_096,
                max_age_ms: 600_000,
            },
        )
        .unwrap()
    }

    fn cpu_alarm(window: usize) -> AlarmEvaluator {
        AlarmEvaluator::new(vec![AlarmRule {
            name: "cpu-high".into(),
            metric: "cpu_millicores".into(),
            operator: Operator::GreaterThan,
            threshold: 800,
            window_samples: window,
        }])
        .unwrap()
    }

    #[test]
    fn sample_and_alarm_round_trip_through_the_encoding() {
        let sample = MetricRecord::Sample {
            metric: "cpu_millicores".into(),
            value: -5,
            at_ms: 42,
        };
        let alarm = MetricRecord::Alarm(AlarmEvent {
            rule: "cpu-high".into(),
            state: AlarmState::Resolved,
            at_ms: 43,
        });
        for record in [sample, alarm] {
            let bytes = record.encode().unwrap();
            assert_eq!(MetricRecord::decode(&bytes).unwrap(), record);
        }
    }

    #[test]
    fn decode_refuses_truncated_unknown_and_trailing_input() {
        let bytes = MetricRecord::Sample {
            metric: "m".into(),
            value: 1,
            at_ms: 2,
        }
        .encode()
        .unwrap();
        for cut in 0..bytes.len() {
            assert!(MetricRecord::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut unknown = bytes.clone();
        unknown[0] = 9;
        assert_eq!(
            MetricRecord::decode(&unknown),
            Err(MetricRecordError::UnknownKind(9))
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            MetricRecord::decode(&trailing),
            Err(MetricRecordError::TrailingBytes)
        );
        let alarm = MetricRecord::Alarm(AlarmEvent {
            rule: "r".into(),
            state: AlarmState::Firing,
            at_ms: 0,
        })
        .encode()
        .unwrap();
        let mut bad_state = alarm.clone();
        bad_state[3] = 7;
        assert_eq!(
            MetricRecord::decode(&bad_state),
            Err(MetricRecordError::UnknownState(7))
        );
    }

    #[test]
    fn names_are_checked_on_encode() {
        let empty = MetricRecord::Sample {
            metric: String::new(),
            value: 0,
            at_ms: 0,
        };
        assert_eq!(empty.encode(), Err(MetricRecordError::NameEmpty));
        let long = MetricRecord::Sample {
            metric: "x".repeat(MAX_RULE_NAME_BYTES + 1),
            value: 0,
            at_ms: 0,
        };
        assert!(matches!(
            long.encode(),
            Err(MetricRecordError::NameTooLong { .. })
        ));
    }

    #[test]
    fn samples_land_on_the_metrics_stream_and_alarms_follow_their_sample() {
        let mut pipeline = MetricPipeline::new(buffer(), cpu_alarm(2));
        assert!(pipeline
            .record_sample("cpu_millicores", 900, 1)
            .unwrap()
            .is_empty());
        let events = pipeline.record_sample("cpu_millicores", 950, 2).unwrap();
        assert_eq!(events.len(), 1);
        assert!(pipeline.is_firing("cpu-high"));

        let records = pipeline.take_records();
        let decoded: Vec<MetricRecord> = records
            .iter()
            .map(|r| {
                assert_eq!(r.stream, Stream::Metrics);
                MetricRecord::decode(&r.payload).unwrap()
            })
            .collect();
        assert_eq!(
            decoded,
            vec![
                MetricRecord::Sample {
                    metric: "cpu_millicores".into(),
                    value: 900,
                    at_ms: 1
                },
                MetricRecord::Sample {
                    metric: "cpu_millicores".into(),
                    value: 950,
                    at_ms: 2
                },
                MetricRecord::Alarm(AlarmEvent {
                    rule: "cpu-high".into(),
                    state: AlarmState::Firing,
                    at_ms: 2
                }),
            ]
        );
    }

    #[test]
    fn unwatched_metric_records_a_sample_but_no_alarm() {
        let mut pipeline = MetricPipeline::new(buffer(), cpu_alarm(1));
        assert!(pipeline
            .record_sample("memory_bytes", 1, 1)
            .unwrap()
            .is_empty());
        assert_eq!(pipeline.take_records().len(), 1);
    }

    #[test]
    fn oversize_sample_is_refused_and_recorded_as_a_gap() {
        let tiny = LeaseBuffer::new(
            "lease-a",
            BufferLimits {
                max_bytes: 8,
                max_age_ms: 1_000,
            },
        )
        .unwrap();
        let mut pipeline = MetricPipeline::new(tiny, cpu_alarm(1));
        let err = pipeline.record_sample("cpu_millicores", 1, 1).unwrap_err();
        assert!(matches!(
            err,
            PipelineError::Buffer(ObservationError::RecordTooLarge { .. })
        ));
        assert_eq!(pipeline.take_gaps().len(), 1);
    }
}
