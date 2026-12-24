//! Tenant observation buffer, ADR-053 §7-§8 (Refs #343).
//!
//! This module is pure, dependency-free bookkeeping for one lease:
//!
//! - [`LeaseBuffer`]: a bounded buffer of log records with a sequence number per
//!   `(lease, stream)`. Every record that is dropped (byte cap, age cap, an
//!   oversized record, or lease termination) is accounted for in a
//!   [`GapRecord`], so a drop is never silent (ADR-053 §8).
//! - [`SequenceCursor`]: the client-side sequence check (ADR-053 §7). It reports
//!   in-order records, refuses duplicates and surfaces every gap.
//!
//! Not in this slice: capturing container output, the HPKE envelope, digest
//! signatures, sink pushes and alarm evaluation. Those depend on the hybrid KEM
//! and composite signature of ADR-050 and on executor wiring, and are separate
//! slices. Nothing in the running Agent calls this module yet.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

/// Container output stream, as ADR-053 §4 names them, plus the tenant metrics
/// stream (ADR-053 §5-§6) so metric samples and alarm events share the same
/// bounded, sequenced, sealed path as logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stream {
    Stdout,
    Stderr,
    Metrics,
}

impl Stream {
    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
            Stream::Metrics => "metrics",
        }
    }

    fn index(self) -> usize {
        match self {
            Stream::Stdout => 0,
            Stream::Stderr => 1,
            Stream::Metrics => 2,
        }
    }
}

/// One buffered log record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub stream: Stream,
    pub sequence: u64,
    pub received_at_ms: u64,
    pub payload: Vec<u8>,
}

/// Records dropped for one stream over one contiguous sequence range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapRecord {
    pub stream: Stream,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
}

/// `dropped_records` marker meaning "an unknown number of lines were lost" (SG52). It is the one
/// value no count takes: a counted gap is capped at [`MAX_KNOWN_DROPPED`]. The reader prints the
/// time range, never a number, for it. Rust and Go share the value (vectors in both test suites).
pub const UNKNOWN_DROPPED: u64 = u64::MAX;

/// The largest real count a gap can carry: one below [`UNKNOWN_DROPPED`].
pub const MAX_KNOWN_DROPPED: u64 = UNKNOWN_DROPPED - 1;

impl GapRecord {
    /// A gap over `first..=last` whose number of lost lines is not known.
    pub fn unknown(stream: Stream, first_sequence: u64, last_sequence: u64) -> Self {
        Self {
            stream,
            first_sequence,
            last_sequence,
            dropped_records: UNKNOWN_DROPPED,
            dropped_bytes: 0,
        }
    }

    /// Whether the number of lost lines is not known.
    pub fn is_unknown(&self) -> bool {
        self.dropped_records == UNKNOWN_DROPPED
    }
}

/// The time Docker stamped on a container log line (SG52), as whole seconds since the Unix epoch and
/// nanoseconds. Lines compare in time order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DockerTime {
    pub seconds: i64,
    pub nanos: u32,
}

/// A container log line's Docker time with the container it came from (SG52). Positions are kept
/// per container, so a restart resumes each container from its own last sealed line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineStamp {
    pub container: Arc<str>,
    pub time: DockerTime,
}

/// Fixed caps for one lease buffer (ADR-053 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferLimits {
    pub max_bytes: usize,
    pub max_age_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationError {
    EmptyLeaseId,
    ZeroByteCap,
    RecordTooLarge { len: usize, max: usize },
    SequenceExhausted,
    Terminated,
}

impl fmt::Display for ObservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ObservationError::EmptyLeaseId => write!(f, "lease id must not be empty"),
            ObservationError::ZeroByteCap => write!(f, "byte cap must be greater than zero"),
            ObservationError::RecordTooLarge { len, max } => {
                write!(f, "record of {len} bytes exceeds the {max}-byte cap")
            }
            ObservationError::SequenceExhausted => write!(f, "sequence number exhausted"),
            ObservationError::Terminated => write!(f, "lease is terminal; no further records"),
        }
    }
}

impl std::error::Error for ObservationError {}

/// Bounded per-lease buffer. Records are kept in arrival order, so the oldest
/// record is always at the front and is the first to be dropped.
#[derive(Debug)]
pub struct LeaseBuffer {
    lease_id: String,
    limits: BufferLimits,
    records: VecDeque<Record>,
    bytes: usize,
    next_sequence: [u64; 3],
    gaps: Vec<GapRecord>,
    terminated: bool,
}

impl LeaseBuffer {
    pub fn new(lease_id: &str, limits: BufferLimits) -> Result<Self, ObservationError> {
        if lease_id.is_empty() {
            return Err(ObservationError::EmptyLeaseId);
        }
        if limits.max_bytes == 0 {
            return Err(ObservationError::ZeroByteCap);
        }
        Ok(Self {
            lease_id: lease_id.to_owned(),
            limits,
            records: VecDeque::new(),
            bytes: 0,
            next_sequence: [0, 0, 0],
            gaps: Vec::new(),
            terminated: false,
        })
    }

    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn byte_cap(&self) -> usize {
        self.limits.max_bytes
    }

    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// Appends one record. Expired records are dropped first, then the oldest
    /// records are dropped until the new one fits under the byte cap. A record
    /// larger than the whole cap is refused and recorded as a gap of one.
    pub fn push(
        &mut self,
        stream: Stream,
        received_at_ms: u64,
        payload: Vec<u8>,
    ) -> Result<u64, ObservationError> {
        if self.terminated {
            return Err(ObservationError::Terminated);
        }
        let sequence = self.take_sequence(stream)?;
        if payload.len() > self.limits.max_bytes {
            let len = payload.len();
            self.note_drop(stream, sequence, len as u64);
            return Err(ObservationError::RecordTooLarge {
                len,
                max: self.limits.max_bytes,
            });
        }

        self.expire(received_at_ms);
        while self.bytes + payload.len() > self.limits.max_bytes {
            self.drop_oldest();
        }

        self.bytes += payload.len();
        self.records.push_back(Record {
            stream,
            sequence,
            received_at_ms,
            payload,
        });
        Ok(sequence)
    }

    /// Drops every record received before `now_ms - max_age_ms`.
    pub fn expire(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(self.limits.max_age_ms);
        while self
            .records
            .front()
            .is_some_and(|oldest| oldest.received_at_ms < cutoff)
        {
            self.drop_oldest();
        }
    }

    /// Marks the lease terminal (ADR-053 §7, stopped lease). The buffer is
    /// emptied into gap records and no further record is accepted.
    pub fn terminate(&mut self) {
        while !self.records.is_empty() {
            self.drop_oldest();
        }
        self.terminated = true;
    }

    /// Removes and returns the buffered records, oldest first.
    pub fn take_records(&mut self) -> Vec<Record> {
        self.bytes = 0;
        self.records.drain(..).collect()
    }

    /// Removes and returns the gap records accumulated so far.
    pub fn take_gaps(&mut self) -> Vec<GapRecord> {
        std::mem::take(&mut self.gaps)
    }

    fn take_sequence(&mut self, stream: Stream) -> Result<u64, ObservationError> {
        let slot = &mut self.next_sequence[stream.index()];
        let sequence = *slot;
        *slot = slot
            .checked_add(1)
            .ok_or(ObservationError::SequenceExhausted)?;
        Ok(sequence)
    }

    fn drop_oldest(&mut self) {
        if let Some(record) = self.records.pop_front() {
            self.bytes -= record.payload.len();
            self.note_drop(record.stream, record.sequence, record.payload.len() as u64);
        }
    }

    /// Extends the last gap of the same stream when the dropped sequence
    /// continues it, otherwise opens a new gap. Dropped ranges are never merged
    /// across streams.
    fn note_drop(&mut self, stream: Stream, sequence: u64, bytes: u64) {
        if let Some(gap) = self
            .gaps
            .iter_mut()
            .rev()
            .find(|gap| gap.stream == stream)
            .filter(|gap| gap.last_sequence.checked_add(1) == Some(sequence))
        {
            gap.last_sequence = sequence;
            if !gap.is_unknown() {
                gap.dropped_records = (gap.dropped_records + 1).min(MAX_KNOWN_DROPPED);
            }
            gap.dropped_bytes = gap.dropped_bytes.saturating_add(bytes);
            return;
        }
        self.gaps.push(GapRecord {
            stream,
            first_sequence: sequence,
            last_sequence: sequence,
            dropped_records: 1,
            dropped_bytes: bytes,
        });
    }
}

/// Result of checking one incoming sequence number on the client side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceCheck {
    InOrder,
    /// Already seen, or below a gap the client has moved past. It is refused.
    Duplicate,
    /// Records `missing_first..=missing_last` never arrived and must be shown as a gap.
    Gap {
        missing_first: u64,
        missing_last: u64,
    },
}

/// Client-side cursor for one `(lease, stream)` (ADR-053 §7).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SequenceCursor {
    next: u64,
}

impl SequenceCursor {
    pub fn check(&mut self, sequence: u64) -> SequenceCheck {
        if sequence < self.next {
            return SequenceCheck::Duplicate;
        }
        if sequence == self.next {
            self.next = self.next.saturating_add(1);
            return SequenceCheck::InOrder;
        }
        let missing_first = self.next;
        let missing_last = sequence - 1;
        self.next = sequence.saturating_add(1);
        SequenceCheck::Gap {
            missing_first,
            missing_last,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max_bytes: usize, max_age_ms: u64) -> BufferLimits {
        BufferLimits {
            max_bytes,
            max_age_ms,
        }
    }

    #[test]
    fn rejects_empty_lease_and_zero_cap() {
        assert_eq!(
            LeaseBuffer::new("", limits(10, 10)).unwrap_err(),
            ObservationError::EmptyLeaseId
        );
        assert_eq!(
            LeaseBuffer::new("lease-a", limits(0, 10)).unwrap_err(),
            ObservationError::ZeroByteCap
        );
    }

    #[test]
    fn sequences_are_per_stream_and_keep_everything_under_cap() {
        let mut buf = LeaseBuffer::new("lease-a", limits(100, 1_000)).unwrap();
        assert_eq!(buf.push(Stream::Stdout, 0, b"a".to_vec()), Ok(0));
        assert_eq!(buf.push(Stream::Stderr, 0, b"b".to_vec()), Ok(0));
        assert_eq!(buf.push(Stream::Stdout, 1, b"c".to_vec()), Ok(1));
        assert_eq!(buf.len(), 3);
        assert_eq!(buf.bytes(), 3);
        assert!(buf.take_gaps().is_empty());

        let records = buf.take_records();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].stream, Stream::Stdout);
        assert_eq!(records[1].stream, Stream::Stderr);
        assert_eq!(buf.bytes(), 0);
    }

    #[test]
    fn byte_cap_evicts_oldest_and_records_exact_gap() {
        let mut buf = LeaseBuffer::new("lease-a", limits(10, 1_000)).unwrap();
        buf.push(Stream::Stdout, 0, vec![0; 4]).unwrap(); // seq 0
        buf.push(Stream::Stdout, 0, vec![0; 4]).unwrap(); // seq 1
        buf.push(Stream::Stdout, 0, vec![0; 4]).unwrap(); // seq 2, evicts seq 0

        assert_eq!(buf.len(), 2);
        assert_eq!(buf.bytes(), 8);
        assert_eq!(
            buf.take_gaps(),
            vec![GapRecord {
                stream: Stream::Stdout,
                first_sequence: 0,
                last_sequence: 0,
                dropped_records: 1,
                dropped_bytes: 4,
            }]
        );
        let kept: Vec<u64> = buf.take_records().iter().map(|r| r.sequence).collect();
        assert_eq!(kept, vec![1, 2]);
    }

    #[test]
    fn consecutive_drops_on_one_stream_form_one_gap() {
        let mut buf = LeaseBuffer::new("lease-a", limits(4, 1_000)).unwrap();
        for _ in 0..4 {
            buf.push(Stream::Stdout, 0, vec![0; 4]).unwrap();
        }
        // Seqs 0, 1, 2 were evicted in turn; seq 3 is still buffered.
        let gaps = buf.take_gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].first_sequence, 0);
        assert_eq!(gaps[0].last_sequence, 2);
        assert_eq!(gaps[0].dropped_records, 3);
        assert_eq!(gaps[0].dropped_bytes, 12);
    }

    #[test]
    fn oversized_record_is_refused_and_recorded_as_gap() {
        let mut buf = LeaseBuffer::new("lease-a", limits(4, 1_000)).unwrap();
        let err = buf.push(Stream::Stderr, 0, vec![0; 5]).unwrap_err();
        assert_eq!(err, ObservationError::RecordTooLarge { len: 5, max: 4 });
        assert!(buf.is_empty());
        let gaps = buf.take_gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].stream, Stream::Stderr);
        assert_eq!(gaps[0].first_sequence, 0);
        assert_eq!(gaps[0].dropped_bytes, 5);

        // The next record continues the sequence, so the client sees the gap.
        assert_eq!(buf.push(Stream::Stderr, 0, vec![1]), Ok(1));
    }

    #[test]
    fn age_cap_drops_expired_records_with_gap() {
        let mut buf = LeaseBuffer::new("lease-a", limits(100, 50)).unwrap();
        buf.push(Stream::Stdout, 0, b"old".to_vec()).unwrap();
        buf.push(Stream::Stdout, 40, b"mid".to_vec()).unwrap();
        buf.expire(100); // cutoff is 50: the record at t=0 expires, t=40 expires too

        assert_eq!(buf.len(), 0);
        let gaps = buf.take_gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].first_sequence, 0);
        assert_eq!(gaps[0].last_sequence, 1);
        assert_eq!(gaps[0].dropped_records, 2);
    }

    #[test]
    fn terminate_flushes_into_gaps_and_refuses_further_records() {
        let mut buf = LeaseBuffer::new("lease-a", limits(100, 1_000)).unwrap();
        buf.push(Stream::Stdout, 0, b"x".to_vec()).unwrap();
        buf.push(Stream::Stdout, 0, b"y".to_vec()).unwrap();
        buf.terminate();

        assert!(buf.is_terminated());
        assert!(buf.is_empty());
        assert_eq!(buf.bytes(), 0);
        let gaps = buf.take_gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].dropped_records, 2);
        assert_eq!(
            buf.push(Stream::Stdout, 0, b"z".to_vec()),
            Err(ObservationError::Terminated)
        );
    }

    #[test]
    fn buffers_of_two_leases_do_not_share_bytes_or_sequences() {
        let mut a = LeaseBuffer::new("lease-a", limits(4, 1_000)).unwrap();
        let mut b = LeaseBuffer::new("lease-b", limits(4, 1_000)).unwrap();
        a.push(Stream::Stdout, 0, vec![0; 4]).unwrap();
        b.push(Stream::Stdout, 0, vec![0; 4]).unwrap();

        // Filling A evicts only A's record; B keeps its own.
        a.push(Stream::Stdout, 0, vec![0; 4]).unwrap();
        assert_eq!(a.take_gaps().len(), 1);
        assert_eq!(b.len(), 1);
        assert!(b.take_gaps().is_empty());
        assert_eq!(b.push(Stream::Stdout, 0, vec![1]), Ok(1));
    }

    #[test]
    fn cursor_accepts_in_order_and_surfaces_gaps() {
        let mut cursor = SequenceCursor::default();
        assert_eq!(cursor.check(0), SequenceCheck::InOrder);
        assert_eq!(cursor.check(1), SequenceCheck::InOrder);
        assert_eq!(
            cursor.check(4),
            SequenceCheck::Gap {
                missing_first: 2,
                missing_last: 3
            }
        );
        assert_eq!(cursor.check(5), SequenceCheck::InOrder);
    }

    #[test]
    fn cursor_refuses_replays_and_late_records() {
        let mut cursor = SequenceCursor::default();
        assert_eq!(cursor.check(0), SequenceCheck::InOrder);
        assert_eq!(cursor.check(0), SequenceCheck::Duplicate);
        assert_eq!(
            cursor.check(2),
            SequenceCheck::Gap {
                missing_first: 1,
                missing_last: 1
            }
        );
        // Record 1 arrives after the client moved past it: refused, not reopened.
        assert_eq!(cursor.check(1), SequenceCheck::Duplicate);
        assert_eq!(cursor.check(3), SequenceCheck::InOrder);
    }

    #[test]
    fn gap_records_from_buffer_are_seen_by_cursor() {
        let mut buf = LeaseBuffer::new("lease-a", limits(4, 1_000)).unwrap();
        let mut cursor = SequenceCursor::default();
        buf.push(Stream::Stdout, 0, vec![0; 4]).unwrap(); // seq 0
        buf.push(Stream::Stdout, 0, vec![0; 4]).unwrap(); // seq 1, evicts 0

        // The client receives only seq 1 and must see the gap for seq 0.
        let record = buf.take_records().remove(0);
        assert_eq!(
            cursor.check(record.sequence),
            SequenceCheck::Gap {
                missing_first: 0,
                missing_last: 0
            }
        );
    }
}

#[cfg(test)]
mod unknown_gap_tests {
    use super::*;

    #[test]
    fn an_unknown_gap_stays_unknown_when_more_drops_join_it() {
        let mut gap = GapRecord::unknown(Stream::Stdout, 4, 4);
        gap.last_sequence = 5;
        assert!(gap.is_unknown());
        assert_eq!(gap.dropped_records, UNKNOWN_DROPPED);
    }

    #[test]
    fn the_sentinel_is_one_above_every_count() {
        assert_eq!(MAX_KNOWN_DROPPED + 1, UNKNOWN_DROPPED);
        let known = GapRecord {
            stream: Stream::Stdout,
            first_sequence: 0,
            last_sequence: 0,
            dropped_records: MAX_KNOWN_DROPPED,
            dropped_bytes: 0,
        };
        assert!(!known.is_unknown());
    }
}
