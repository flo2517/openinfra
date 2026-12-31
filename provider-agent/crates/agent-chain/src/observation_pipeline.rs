//! The Agent's observation pipeline (ADR-053 Amendment 4, issue #343): a bounded queue
//! between the workload's log and metric capture and the durable batch writer.
//!
//! Producers never wait. [`PipelineSender::offer`] is a non-blocking send: when the
//! queue is full, the record is counted as dropped and the call returns at once.
//!
//! The worker owns the [`BatchWriter`]. Each stream's sequence numbers are contiguous
//! from the producer. When the worker sees a jump, the missing range was dropped, and
//! it declares that range as a [`GapRecord`] inside the next batch, with the dropped
//! record and byte counts.
//!
//! A batch whose write was refused is frozen. Its bytes stay in the writer's pending file
//! and are retried as they are, on the flush interval. A refused range is never sealed
//! again and never declared lost: records that arrive meanwhile are counted as dropped and
//! declared in a later range, once the frozen batch is through. While the store is gone,
//! the stream stops sealing and retries; it resumes with the same bytes when the store returns.
//!
//! Shutdown never waits on a store beyond one attempt. A batch that was
//! attempted stays in the writer's pending file, which the next start puts. Records
//! still queued at shutdown are sealed only if the store accepts them. Whatever is not
//! sealed is covered by the observation marker: the next start declares every sequence
//! up to the last one offered and not yet recorded, as one gap, so the tail is never
//! silent. The marker keeps the bytes count at zero for that tail, since they are unknown.
//!
//! Off by default: see `ObservationSettings::enabled` in `agent-core`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use agent_core::observation::LineStamp;
use agent_core::observation::{GapRecord, Record, Stream};
use tracing::{info, warn};

use crate::observation_chain::{write_atomic, BatchStore, BatchWriter, ChainError};
use crate::observation_seal::{BatchHeader, MAX_GAPS, MAX_PLAINTEXT_BYTES, MAX_RECORDS};

/// The object a provider's key statement is published under, in the store's root.
/// The Go reader fetches this name, so it is fixed here.
pub const STATEMENT_OBJECT: &str = "provider-key/statement-v1.bin";

/// The marker file, kept beside the stream's chain state.
pub const MARKER_FILE: &str = "observation-marker.json";

/// Tries per statement publish.
pub const STATEMENT_ATTEMPTS: u32 = 5;

/// The largest record the pipeline accepts (OW4). A larger record is dropped and counted,
/// and its sequence is declared lost in a later range like any other drop.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;

/// The most an encoded record adds to its payload, the most an encoded gap takes, and the most the
/// batch's own fields take. A batch is written before these could pass what the sealer takes
/// ([`MAX_PLAINTEXT_BYTES`]): one it refuses would never get through, and the stream behind it neither.
const RECORD_OVERHEAD: usize = 32;
const GAP_BYTES: usize = 64;
const HEADER_BYTES: usize = 256;

/// Pipelines one Agent process may run at once (OW4).
pub const MAX_PIPELINES: usize = 64;

/// Refusals from [`spawn`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PipelineError {
    #[error("{MAX_PIPELINES} observation pipelines are already running")]
    TooMany,
}

/// The running pipelines of one Agent process, counted against a limit. The caller makes
/// one, usually with [`MAX_PIPELINES`], and passes it to every [`spawn`].
#[derive(Debug, Clone)]
pub struct PipelineSlots {
    running: Arc<AtomicUsize>,
    max: usize,
    /// The running metrics pipelines, counted apart: see [`PipelineSlots::for_metrics`].
    metrics: Arc<AtomicUsize>,
}

impl PipelineSlots {
    pub fn new(max: usize) -> Self {
        Self {
            running: Arc::new(AtomicUsize::new(0)),
            max,
            metrics: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The slots of the metrics pipelines: half the limit, on top of it. A lease has one metrics
    /// stream for its two log streams, so metrics never take a slot that another lease's logs need.
    pub fn for_metrics(&self) -> Self {
        Self {
            running: Arc::clone(&self.metrics),
            max: self.max / 2,
            metrics: Arc::clone(&self.metrics),
        }
    }

    fn take(&self) -> Option<Slot> {
        let mut current = self.running.load(Ordering::SeqCst);
        loop {
            if current >= self.max {
                return None;
            }
            match self.running.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(Slot {
                        running: Arc::clone(&self.running),
                    })
                }
                Err(seen) => current = seen,
            }
        }
    }
}

/// One running pipeline's place in its [`PipelineSlots`]. Released when its worker ends.
struct Slot {
    running: Arc<AtomicUsize>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.running.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The longest wait between two retries of a frozen batch.
pub const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// The wait after the next refused retry: doubled, between the flush interval and the cap.
pub fn next_retry_delay(current: Duration, flush_interval: Duration) -> Duration {
    (current * 2).clamp(flush_interval, MAX_RETRY_DELAY)
}

/// Dropped records and bytes not yet declared in a batch, shared with the producers, and
/// the stream's health for the caller to report.
#[derive(Debug, Default)]
struct Drops {
    records: AtomicU64,
    bytes: AtomicU64,
    frozen: AtomicBool,
    refusals: AtomicU64,
    diverged: AtomicBool,
    /// An unknown-count gap was refused while the stream was frozen or stopped (SG61). The next hole
    /// covers its numbers, so that hole is declared with an unknown count too.
    unknown_refused: AtomicBool,
}

/// A stream's health: whether a batch is frozen waiting for the store, and how many
/// writes the store has refused in total. The caller exports these as status and metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamHealth {
    pub frozen: bool,
    pub refusals: u64,
    /// The store holds other bytes at the next sequence: the stream stopped sealing.
    pub diverged: bool,
}

/// The result of [`PipelineSender::offer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    Queued,
    Dropped,
}

/// One record in the queue, with the Docker time of its line when it had one (SG52). The time goes
/// with the record into the batch, so the writer can keep the position of the last sealed line.
struct Queued {
    record: Record,
    stamp: Option<LineStamp>,
}

/// What the queue carries: a line, or a gap whose number of lost lines is not known (SG52). A gap
/// takes the sequence numbers it needs and nothing computed from a count.
enum Queue {
    Line(Queued),
    UnknownGap { first: u64, last: u64 },
}

/// The producer side of one stream's pipeline. Cheap to clone.
#[derive(Clone)]
pub struct PipelineSender {
    tx: SyncSender<Queue>,
    drops: Arc<Drops>,
    /// One more than the last sequence offered, so 0 means none yet.
    offered: Arc<AtomicU64>,
}

impl PipelineSender {
    /// Queues a record without waiting. A full or closed queue drops and counts it.
    /// The sequence counts as offered either way, so a shutdown marker covers it.
    pub fn offer(&self, record: Record) -> Offer {
        self.offer_stamped(record, None)
    }

    /// As [`PipelineSender::offer`], with the line's Docker time (SG52).
    pub fn offer_stamped(&self, record: Record, stamp: Option<LineStamp>) -> Offer {
        self.offered
            .fetch_max(record.sequence.saturating_add(1), Ordering::SeqCst);
        if record.payload.len() > MAX_RECORD_BYTES {
            self.drops.records.fetch_add(1, Ordering::Relaxed);
            self.drops
                .bytes
                .fetch_add(record.payload.len() as u64, Ordering::Relaxed);
            return Offer::Dropped;
        }
        match self.tx.try_send(Queue::Line(Queued { record, stamp })) {
            Ok(()) => Offer::Queued,
            Err(TrySendError::Full(item)) | Err(TrySendError::Disconnected(item)) => {
                let Queue::Line(queued) = item else {
                    return Offer::Dropped;
                };
                self.drops.records.fetch_add(1, Ordering::Relaxed);
                self.drops
                    .bytes
                    .fetch_add(queued.record.payload.len() as u64, Ordering::Relaxed);
                Offer::Dropped
            }
        }
    }

    /// Queues a gap over `first..=last` whose number of lost lines is not known (SG52). It waits
    /// for room, so it is not dropped while the queue is full; only a stopped pipeline refuses it.
    pub fn offer_unknown_gap(&self, first: u64, last: u64) -> Offer {
        self.offered
            .fetch_max(last.saturating_add(1), Ordering::SeqCst);
        match self.tx.send(Queue::UnknownGap { first, last }) {
            Ok(()) => Offer::Queued,
            Err(_) => Offer::Dropped,
        }
    }

    /// The stream's health: a frozen batch waiting for the store, and refusals so far.
    pub fn health(&self) -> StreamHealth {
        StreamHealth {
            frozen: self.drops.frozen.load(Ordering::SeqCst),
            refusals: self.drops.refusals.load(Ordering::Relaxed),
            diverged: self.drops.diverged.load(Ordering::SeqCst),
        }
    }

    /// Records dropped and not yet declared in a batch: (records, bytes).
    pub fn undeclared_drops(&self) -> (u64, u64) {
        (
            self.drops.records.load(Ordering::Relaxed),
            self.drops.bytes.load(Ordering::Relaxed),
        )
    }
}

/// How the worker batches records.
#[derive(Debug, Clone, Copy)]
pub struct PipelineConfig {
    pub queue_capacity: usize,
    pub batch_records: usize,
    pub flush_interval: Duration,
}

/// A running pipeline: its producer handle and the worker that owns the writer.
pub struct Running<S: BatchStore> {
    pub sender: PipelineSender,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<BatchWriter<S>>,
}

impl<S: BatchStore> Running<S> {
    /// Stops the pipeline: queued records are written while the store accepts them,
    /// then the worker writes the marker and returns the writer. It never waits on a
    /// store beyond the bounded attempts, so a dead store cannot hang shutdown.
    pub fn finish(self) -> BatchWriter<S> {
        self.stop.store(true, Ordering::SeqCst);
        drop(self.sender);
        self.handle.join().expect("observation worker panicked")
    }
}

/// How long a head that failed to store waits before the next try (SG16).
pub const HEAD_RETRY_WAIT: Duration = Duration::from_secs(30);

/// Whether a head try is due: nothing waits, or the wait has passed (SG16).
pub fn head_attempt_due(retry_at: Option<Instant>, now: Instant) -> bool {
    retry_at.is_none_or(|at| now >= at)
}

/// The chain's finalized block number, as the worker reads it for heads (SG4). `None` when the
/// chain cannot be read now: no head is written then, and nothing is guessed. The source must be
/// cheap (it is read on each worker wake); the chain read is the caller's to cache.
pub type HeightSource = Arc<dyn Fn() -> Option<(u64, [u8; 32])> + Send + Sync>;

/// Starts one stream's pipeline without heads: the bounded queue and its worker thread.
/// Refused when the `slots` are all taken.
pub fn spawn<S>(
    writer: BatchWriter<S>,
    marker: PathBuf,
    lease_id: u64,
    stream: Stream,
    config: PipelineConfig,
    slots: &PipelineSlots,
) -> Result<Running<S>, PipelineError>
where
    S: BatchStore + Send + 'static,
{
    spawn_with_heads(
        writer,
        marker,
        lease_id,
        stream,
        config,
        slots,
        Arc::new(|| None),
    )
}

/// Starts one stream's pipeline and its signed heads (SG4), read at the finalized height
/// from `height`. Refused when the `slots` are all taken.
pub fn spawn_with_heads<S>(
    writer: BatchWriter<S>,
    marker: PathBuf,
    lease_id: u64,
    stream: Stream,
    config: PipelineConfig,
    slots: &PipelineSlots,
    height: HeightSource,
) -> Result<Running<S>, PipelineError>
where
    S: BatchStore + Send + 'static,
{
    let slot = slots.take().ok_or(PipelineError::TooMany)?;
    let (tx, rx) = mpsc::sync_channel(config.queue_capacity.max(1));
    let drops = Arc::new(Drops::default());
    let offered = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    // Read before the thread starts, so the session can reserve numbers only after this (SG52).
    let previous = read_marker(&marker);
    let worker = Worker {
        drops: Arc::clone(&drops),
        offered: Arc::clone(&offered),
        stop: Arc::clone(&stop),
        marker,
        lease_id,
        stream,
        config,
        height,
        previous,
    };
    let handle = thread::spawn(move || {
        let _slot = slot;
        worker.run(writer, rx)
    });
    Ok(Running {
        sender: PipelineSender { tx, drops, offered },
        stop,
        handle,
    })
}

/// The batch being filled, not yet written.
#[derive(Default)]
struct Pending {
    first: Option<u64>,
    last: u64,
    records: Vec<Record>,
    /// The Docker time and container of each record, in the same order (SG52).
    stamps: Vec<Option<LineStamp>>,
    gaps: Vec<GapRecord>,
    /// At least what the records and gaps take once encoded.
    bytes: usize,
    /// True once a write of this batch was attempted. Its bytes are then fixed: they are
    /// retried as they are, and records arriving meanwhile are counted as dropped.
    frozen: bool,
    /// The earliest time the frozen batch is retried, and the current wait between retries.
    next_retry: Option<Instant>,
    retry_delay: Duration,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    fn push_gap(&mut self, gap: GapRecord) {
        self.first.get_or_insert(gap.first_sequence);
        self.last = gap.last_sequence;
        self.bytes += GAP_BYTES;
        self.gaps.push(gap);
    }

    /// Whether `payload` more bytes and two more gaps still make a batch the sealer takes.
    fn has_room(&self, payload: usize) -> bool {
        self.bytes + payload + RECORD_OVERHEAD + 2 * GAP_BYTES + HEADER_BYTES <= MAX_PLAINTEXT_BYTES
            && self.records.len() < MAX_RECORDS
            && self.gaps.len() + 2 <= MAX_GAPS
    }
}

struct Worker {
    drops: Arc<Drops>,
    offered: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    marker: PathBuf,
    lease_id: u64,
    stream: Stream,
    config: PipelineConfig,
    height: HeightSource,
    /// The marker as the previous run left it, read before this worker's thread started (SG52).
    previous: Marker,
}

impl Worker {
    fn run<S: BatchStore>(
        &self,
        mut writer: BatchWriter<S>,
        rx: Receiver<Queue>,
    ) -> BatchWriter<S> {
        // The next sequence the chain expects: after the last recorded batch, or 0.
        let mut expected = writer.recorded().map_or(0, |(last, _)| last + 1);
        // The same resume rule the session numbered by (SG52), so both agree on the first number.
        let resume = resume_from(self.previous, self.stream, expected);
        expected = resume.start;
        let mut pending = Pending::default();
        if let Some(gap) = resume.gap {
            pending.push_gap(gap);
        }

        let mut stopping = false;
        // SG16: after a failed head, no new try until this instant.
        let mut head_retry_at: Option<Instant> = None;
        loop {
            if self.stop.load(Ordering::SeqCst) {
                stopping = true;
            }
            if !stopping {
                self.heartbeat(&mut writer, &mut head_retry_at);
            }
            if stopping {
                match rx.try_recv() {
                    Ok(record) => self.accept(&mut writer, &mut pending, &mut expected, record),
                    Err(_) => break,
                }
                continue;
            }
            // A frozen batch is retried on its own clock (OW7), not only when the queue goes
            // quiet: a busy stream would otherwise never retry. The wait is gated inside flush.
            if pending.frozen {
                self.flush(&mut writer, &mut pending);
            }
            match rx.recv_timeout(self.config.flush_interval) {
                Ok(record) => self.accept(&mut writer, &mut pending, &mut expected, record),
                Err(RecvTimeoutError::Timeout) => self.flush(&mut writer, &mut pending),
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }

        if !pending.is_empty() {
            // Shutdown makes one attempt now, whatever the retry schedule says.
            pending.next_retry = None;
            self.flush(&mut writer, &mut pending);
        }
        if !pending.is_empty() {
            warn!(first = ?pending.first, "observation batch not written at shutdown; its pending file keeps it");
        }
        let offered = match self.offered.load(Ordering::SeqCst) {
            0 => None,
            next => Some(next - 1),
        };
        // A refused unknown gap is still open: the end is not exact, so the next start declares the
        // offered range with an unknown count (SG61).
        let result = if self.drops.unknown_refused.load(Ordering::SeqCst) {
            let bound = self.offered.load(Ordering::SeqCst);
            write_marker(&self.marker, "open", offered, Some(bound))
        } else {
            write_marker(&self.marker, "closed", offered, None)
        };
        if let Err(error) = result {
            warn!(%error, "observation marker not written at shutdown");
        }
        writer
    }

    /// Writes a head when one is due (SG4): the writer paces heads by finalized blocks, so a
    /// wake with nothing due writes nothing. A failed head is logged, and the next try waits
    /// `HEAD_RETRY_WAIT` (SG16), so a dead store does not block each record. A missing head is
    /// what the reader reports, so nothing is hidden.
    fn heartbeat<S: BatchStore>(
        &self,
        writer: &mut BatchWriter<S>,
        retry_at: &mut Option<Instant>,
    ) {
        // A head says that the log is alive up to its height. While a batch can't get through, or the
        // stream has stopped, it isn't: the head's age is what shows the reader.
        if self.drops.frozen.load(Ordering::SeqCst) || self.drops.diverged.load(Ordering::SeqCst) {
            return;
        }
        if !head_attempt_due(*retry_at, Instant::now()) {
            return;
        }
        let Some((height, block_hash)) = (self.height)() else {
            return;
        };
        match writer.write_head(height, block_hash) {
            Ok(_) => *retry_at = None,
            Err(error) => {
                warn!(%error, "observation head not written; the next try waits");
                *retry_at = Some(Instant::now() + HEAD_RETRY_WAIT);
            }
        }
    }

    fn accept<S: BatchStore>(
        &self,
        writer: &mut BatchWriter<S>,
        pending: &mut Pending,
        expected: &mut u64,
        item: Queue,
    ) {
        let queued = match item {
            Queue::Line(queued) => queued,
            Queue::UnknownGap { first, last } => {
                if !pending.has_room(0) {
                    self.flush(writer, pending);
                }
                self.accept_unknown_gap(pending, expected, first, last);
                return;
            }
        };
        let Queued { record, stamp } = queued;
        if record.sequence < *expected {
            // Already covered by a recorded batch, or a repeat: nothing new.
            return;
        }
        if !pending.has_room(record.payload.len()) {
            self.flush(writer, pending);
        }
        if pending.frozen || self.drops.diverged.load(Ordering::SeqCst) {
            // The attempted batch's bytes are fixed, or the stream stopped sealing. This record is counted as dropped; the
            // hole it leaves is declared in a later range, once the pending batch is through.
            self.drops.records.fetch_add(1, Ordering::Relaxed);
            self.drops
                .bytes
                .fetch_add(record.payload.len() as u64, Ordering::Relaxed);
            return;
        }
        self.declare_hole(pending, *expected, record.sequence);
        pending.first.get_or_insert(record.sequence);
        pending.last = record.sequence;
        *expected = record.sequence + 1;
        pending.bytes += record.payload.len() + RECORD_OVERHEAD;
        pending.records.push(record);
        pending.stamps.push(stamp);
        if pending.records.len() >= self.config.batch_records {
            self.flush(writer, pending);
        }
    }

    /// Declares the numbers from `expected` up to `next`, when there are any: exactly the records the
    /// queue dropped for this stream, unless a gap of unknown count was refused among them. Then the
    /// whole hole has an unknown count.
    fn declare_hole(&self, pending: &mut Pending, expected: u64, next: u64) {
        if next <= expected {
            return;
        }
        let dropped_records = next - expected;
        let dropped_bytes = self.drops.bytes.swap(0, Ordering::Relaxed);
        let _ = self
            .drops
            .records
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(dropped_records))
            });
        let gap = if self.drops.unknown_refused.swap(false, Ordering::SeqCst) {
            GapRecord::unknown(self.stream, expected, next - 1)
        } else {
            GapRecord {
                stream: self.stream,
                first_sequence: expected,
                last_sequence: next - 1,
                dropped_records,
                dropped_bytes,
            }
        };
        pending.push_gap(gap);
    }

    /// Declares a gap of unknown size over `first..=last` (SG52), after any hole before it.
    fn accept_unknown_gap(&self, pending: &mut Pending, expected: &mut u64, first: u64, last: u64) {
        if last < *expected {
            return;
        }
        if pending.frozen || self.drops.diverged.load(Ordering::SeqCst) {
            // Cannot be declared now. Its numbers stay open: the next hole covers them, and declares
            // them with an unknown count, so the loss is never shown as a smaller known count (SG61).
            warn!(
                first,
                last, "unknown-count gap refused: the stream is frozen or stopped"
            );
            self.drops.unknown_refused.store(true, Ordering::SeqCst);
            return;
        }
        let first = first.max(*expected);
        self.declare_hole(pending, *expected, first);
        pending.push_gap(GapRecord::unknown(self.stream, first, last));
        *expected = last + 1;
    }

    /// Writes the pending batch. A batch whose write is attempted and refused is frozen:
    /// its bytes stay in the writer's pending file, and the next flush finishes exactly
    /// those bytes. A refused range is never sealed again, and never declared lost.
    /// The retry runs on the flush interval, so it never blocks the workload.
    fn flush<S: BatchStore>(&self, writer: &mut BatchWriter<S>, pending: &mut Pending) {
        let Some(first) = pending.first else { return };
        if self.drops.diverged.load(Ordering::SeqCst) {
            return;
        }
        if pending.frozen {
            if pending.next_retry.is_some_and(|at| Instant::now() < at) {
                return;
            }
            match writer.finish_pending() {
                Ok(true) => {
                    info!(
                        first,
                        last = pending.last,
                        "attempted observation batch written with its own bytes"
                    );
                    self.drops.frozen.store(false, Ordering::SeqCst);
                    *pending = Pending::default();
                }
                Ok(false) => {
                    // Nothing reached disk, so nothing was attempted: it can be sealed.
                    self.drops.frozen.store(false, Ordering::SeqCst);
                    pending.frozen = false;
                }
                Err(ChainError::Conflict(name)) => {
                    self.drops.diverged.store(true, Ordering::SeqCst);
                    warn!(%name, "chain diverged from the store; the stream stopped sealing");
                }
                Err(error) => {
                    self.drops.refusals.fetch_add(1, Ordering::Relaxed);
                    pending.retry_delay =
                        next_retry_delay(pending.retry_delay, self.config.flush_interval);
                    pending.next_retry = Some(Instant::now() + pending.retry_delay);
                    warn!(%error, first, retry_in = ?pending.retry_delay, "frozen observation batch still refused; the stream stops sealing until the store takes its own bytes");
                }
            }
            return;
        }
        let header = BatchHeader {
            lease_id: self.lease_id,
            stream: self.stream,
            first_sequence: first,
            last_sequence: pending.last,
            // The writer sets the segment: the caller's value is replaced.
            segment: Default::default(),
        };
        match writer.write_stamped(header, &pending.records, &pending.gaps, &pending.stamps) {
            Ok(_) => *pending = Pending::default(),
            Err(ChainError::Conflict(name)) => {
                self.drops.diverged.store(true, Ordering::SeqCst);
                warn!(%name, "chain diverged from the store; the stream stopped sealing");
            }
            Err(error) => {
                warn!(%error, first, last = pending.last, "observation batch write refused; frozen until it is written");
                self.drops.refusals.fetch_add(1, Ordering::Relaxed);
                self.drops.frozen.store(true, Ordering::SeqCst);
                pending.frozen = true;
                pending.retry_delay = self.config.flush_interval;
                pending.next_retry = Some(Instant::now() + pending.retry_delay);
            }
        }
    }
}

/// Where a stream's numbering resumes after a restart, and the gap that covers what the last run may
/// have lost (SG52). The session and the pipeline both use this rule, so they agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resume {
    pub start: u64,
    pub gap: Option<GapRecord>,
}

/// Works out the resume point from the previous run's marker and the next sequence the chain
/// expects. An exact end declares the offered-but-unrecorded range with its count. A run that did
/// not end on purpose declares the range it may have reserved, with an unknown count.
pub(crate) fn resume_from(previous: Marker, stream: Stream, next: u64) -> Resume {
    if previous.exact {
        if let Some(last) = previous.last_offered.filter(|last| *last >= next) {
            return Resume {
                start: last + 1,
                gap: Some(GapRecord {
                    stream,
                    first_sequence: next,
                    last_sequence: last,
                    dropped_records: last - next + 1,
                    dropped_bytes: 0,
                }),
            };
        }
    } else if let Some(bound) = previous.reserved_to.filter(|bound| *bound > next) {
        return Resume {
            start: bound,
            gap: Some(GapRecord::unknown(stream, next, bound - 1)),
        };
    }
    Resume {
        start: next,
        gap: None,
    }
}

/// What a stream's marker says about its last run (SG52).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Marker {
    /// True when the run ended on purpose (a clean stop, or the drain bound), so `last_offered` is
    /// exact. A run that was killed never wrote that.
    pub exact: bool,
    /// The last sequence the run offered, when it wrote one.
    pub last_offered: Option<u64>,
    /// One past the highest sequence the run may have issued. None means none was reserved.
    pub reserved_to: Option<u64>,
}

/// Serialises marker writes within the process: the session reserves numbers while the pipeline
/// writes the end (SG52).
static MARKER_LOCK: Mutex<()> = Mutex::new(());

/// Reads a stream's marker. A missing or unreadable marker says nothing: nothing is declared.
pub(crate) fn read_marker(path: &Path) -> Marker {
    let Ok(bytes) = fs::read(path) else {
        return Marker::default();
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Marker::default();
    };
    Marker {
        exact: matches!(value["state"].as_str(), Some("closed" | "bound")),
        last_offered: value["last_offered"].as_u64(),
        reserved_to: value["reserved_to"].as_u64(),
    }
}

/// Writes a stream's marker atomically. `state` is "open" while the run lives, "closed" after a
/// clean stop and "bound" when the drain bound cut it (SG40).
pub(crate) fn write_marker(
    path: &Path,
    state: &str,
    last_offered: Option<u64>,
    reserved_to: Option<u64>,
) -> Result<(), ChainError> {
    let _guard = MARKER_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let value = serde_json::json!({
        "state": state,
        "last_offered": last_offered,
        "reserved_to": reserved_to,
    });
    write_atomic(path, value.to_string().as_bytes())
}

/// Makes the numbers below `to` reserved: the marker keeps the highest reservation, so after a kill
/// the next start knows every number the run may have issued (SG52). Written while the run is open.
pub(crate) fn reserve_marker(path: &Path, to: u64) -> Result<(), ChainError> {
    let _guard = MARKER_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let current = read_marker(path);
    let reserved = current.reserved_to.unwrap_or(0).max(to);
    let value = serde_json::json!({
        "state": "open",
        "last_offered": serde_json::Value::Null,
        "reserved_to": reserved,
    });
    write_atomic(path, value.to_string().as_bytes())
}

/// Publishes the provider's key statement under [`STATEMENT_OBJECT`], with bounded
/// retries. Identical bytes are idempotent, so publishing again at each start is safe.
/// A different statement already in the store is a conflict and is not retried.
pub fn publish_statement<S: BatchStore>(store: &S, statement: &[u8]) -> Result<(), ChainError> {
    let mut last = None;
    for attempt in 1..=STATEMENT_ATTEMPTS {
        match store.put(STATEMENT_OBJECT, statement) {
            Ok(()) => return Ok(()),
            Err(error @ ChainError::Conflict(_)) => return Err(error),
            Err(error) => {
                warn!(%error, attempt, "provider key statement publish failed");
                last = Some(error);
                if attempt < STATEMENT_ATTEMPTS {
                    thread::sleep(Duration::from_millis(100 * u64::from(attempt)));
                }
            }
        }
    }
    Err(last.expect("at least one attempt"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybridkem::{generate_keypair, PrivateKey, PublicKey};
    use crate::observation_chain::{create_stream, decode_sealed, MemoryStore};
    use crate::observation_seal::{batch_link, open_batch, OpenedBatch};
    use agent_core::composite::{CompositeKeyPair, ParamSet};
    use std::sync::atomic::AtomicU32;
    use std::time::Instant;

    const GENESIS: [u8; 32] = [0x33; 32];
    const LEASE: u64 = 42;
    const FLUSH: Duration = Duration::from_millis(10);

    struct Fixture {
        dir: tempfile::TempDir,
        recipient: PublicKey,
        secret: PrivateKey,
        signer: CompositeKeyPair,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        create_stream(dir.path(), LEASE, Stream::Stdout).unwrap();
        let (recipient, secret) = generate_keypair().unwrap();
        let signer = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        Fixture {
            dir,
            recipient,
            secret,
            signer,
        }
    }

    fn marker(f: &Fixture) -> PathBuf {
        f.dir.path().join(MARKER_FILE)
    }

    fn config(batch_records: usize) -> PipelineConfig {
        PipelineConfig {
            queue_capacity: 64,
            batch_records,
            flush_interval: FLUSH,
        }
    }

    fn record(sequence: u64) -> Record {
        Record {
            stream: Stream::Stdout,
            sequence,
            received_at_ms: 1_000 + sequence,
            payload: format!("line {sequence}").into_bytes(),
        }
    }

    fn writer<S: BatchStore>(f: &Fixture, store: S) -> BatchWriter<S> {
        let signer = std::sync::Arc::new(
            CompositeKeyPair::from_seed(ParamSet::Composite65, &f.signer.seed()).unwrap(),
        );
        BatchWriter::open(
            store,
            f.dir.path().to_path_buf(),
            true,
            f.recipient.clone(),
            GENESIS,
            signer,
        )
        .unwrap()
    }

    /// A store whose next `failures` puts fail, to model a store that is down.
    struct FlakyStore {
        inner: MemoryStore,
        failures: AtomicU32,
    }

    impl BatchStore for FlakyStore {
        fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
            if self
                .failures
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(ChainError::Store("store is down".into()));
            }
            self.inner.put(name, bytes)
        }
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, ChainError> {
            self.inner.get(name)
        }
    }

    fn opened(f: &Fixture, store: &impl BatchStore, name: &str) -> OpenedBatch {
        let sealed = decode_sealed(&store.get(name).unwrap().unwrap()).unwrap();
        open_batch(&f.secret, &GENESIS, &f.signer.public_key(), &sealed).unwrap()
    }

    /// Every sequence from 0 to `upto` is either a record or inside a declared gap,
    /// exactly once, and each batch links to the one before it.
    /// The names in sequence order. A name carries a random segment (SG9), so names do not
    /// sort in log order: order by the first sequence each batch decodes to.
    /// SG16: a failed head waits before the next try; a head due at once has no wait.
    #[test]
    fn a_failed_head_waits_before_the_next_try() {
        let now = Instant::now();
        assert!(head_attempt_due(None, now), "no failure yet: try at once");
        let retry_at = now + HEAD_RETRY_WAIT;
        assert!(
            !head_attempt_due(Some(retry_at), now),
            "still inside the wait"
        );
        assert!(
            head_attempt_due(Some(retry_at), retry_at),
            "the wait has passed"
        );
    }

    /// SG4 through the pipeline: a head is written at the finalized height once a batch is
    /// recorded, it verifies under the head domain, and the batches still form their chain.
    #[test]
    fn heads_are_written_at_the_finalized_height_and_the_batches_still_chain() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let running = spawn_with_heads(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
            Arc::new(|| Some((1_000, [0x77; 32]))),
        )
        .unwrap();
        for sequence in [0, 1, 2] {
            assert_eq!(running.sender.offer(record(sequence)), Offer::Queued);
        }
        // Observed wait, not a fixed sleep: the worker wakes each flush interval.
        let deadline = Instant::now() + Duration::from_secs(10);
        let head = loop {
            let found = store.names().into_iter().find(|n| n.ends_with(".head"));
            if let Some(name) = found {
                break name;
            }
            assert!(Instant::now() < deadline, "no head was written");
            thread::sleep(FLUSH);
        };
        let writer = running.finish();
        assert_eq!(writer.recorded().map(|(last, _)| last), Some(2));

        let bytes = store.get(&head).unwrap().unwrap();
        let decoded = crate::observation_head::decode_head(&bytes).unwrap();
        crate::observation_head::check_head(&f.signer.public_key(), &decoded).unwrap();
        assert_eq!(decoded.height, 1_000);
        assert_eq!(
            decoded.block_hash, [0x77; 32],
            "the head names the finalized block"
        );
        assert_eq!(
            decoded.genesis, GENESIS,
            "the head names the chain it belongs to"
        );

        let names: Vec<String> = store
            .names()
            .into_iter()
            .filter(|n| n.ends_with(".sealed"))
            .collect();
        assert_no_silent_gap(&f, &store, &names, 2);
    }

    fn in_sequence_order(f: &Fixture, store: &impl BatchStore, names: &[String]) -> Vec<String> {
        let mut keyed: Vec<(u64, String)> = names
            .iter()
            .map(|name| (opened(f, store, name).header.first_sequence, name.clone()))
            .collect();
        keyed.sort();
        keyed.into_iter().map(|(_, name)| name).collect()
    }

    fn assert_no_silent_gap(f: &Fixture, store: &impl BatchStore, names: &[String], upto: u64) {
        let names = in_sequence_order(f, store, names);
        let mut seen = vec![0u32; (upto + 1) as usize];
        let mut previous: Option<[u8; 32]> = None;
        for name in &names {
            let sealed = decode_sealed(&store.get(name).unwrap().unwrap()).unwrap();
            let batch = open_batch(&f.secret, &GENESIS, &f.signer.public_key(), &sealed).unwrap();
            if let Some(link) = previous {
                assert_eq!(batch.previous_digest, link, "the chain forks at {name}");
            }
            previous = Some(batch_link(&sealed));
            for r in &batch.records {
                seen[r.sequence as usize] += 1;
            }
            for g in &batch.gaps {
                for s in g.first_sequence..=g.last_sequence {
                    seen[s as usize] += 1;
                }
            }
        }
        assert!(
            seen.iter().all(|&n| n == 1),
            "a sequence is silent or declared twice: {seen:?}"
        );
    }

    #[test]
    fn a_full_queue_drops_the_record_at_once_and_counts_it() {
        let (tx, _rx) = mpsc::sync_channel(1);
        let sender = PipelineSender {
            tx,
            drops: Arc::new(Drops::default()),
            offered: Arc::new(AtomicU64::new(0)),
        };
        assert_eq!(sender.offer(record(0)), Offer::Queued);
        assert_eq!(sender.offer(record(1)), Offer::Dropped);
        assert_eq!(sender.offer(record(2)), Offer::Dropped);
        assert_eq!(sender.undeclared_drops(), (2, 2 * "line 1".len() as u64));
    }

    #[test]
    fn a_queued_unknown_gap_is_declared_with_the_marker_and_no_count() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        for sequence in [0, 1] {
            assert_eq!(running.sender.offer(record(sequence)), Offer::Queued);
        }
        assert_eq!(running.sender.offer_unknown_gap(2, 2), Offer::Queued);
        assert_eq!(running.sender.offer(record(3)), Offer::Queued);
        let writer = running.finish();
        assert_eq!(writer.recorded().map(|(last, _)| last), Some(3));

        let names = in_sequence_order(&f, &store, &store.names());
        let all: Vec<_> = names.iter().map(|name| opened(&f, &store, name)).collect();
        let gaps: Vec<_> = all.iter().flat_map(|batch| batch.gaps.clone()).collect();
        assert_eq!(gaps.len(), 1, "one gap, and no exact hole beside it");
        assert!(gaps[0].is_unknown());
        assert_eq!((gaps[0].first_sequence, gaps[0].last_sequence), (2, 2));
    }

    /// Records the queue dropped just before a gap of unknown size are declared too, with their count.
    #[test]
    fn a_hole_before_an_unknown_gap_is_declared() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(64),
            &slots(),
        )
        .unwrap();
        assert_eq!(running.sender.offer(record(0)), Offer::Queued);
        // 1 and 2 were dropped by a full queue.
        assert_eq!(running.sender.offer_unknown_gap(3, 3), Offer::Queued);
        assert_eq!(running.sender.offer(record(4)), Offer::Queued);
        running.finish();
        let names = in_sequence_order(&f, &store, &store.names());
        let gaps: Vec<_> = names
            .iter()
            .flat_map(|name| opened(&f, &store, name).gaps)
            .collect();
        assert_eq!(gaps.len(), 2);
        assert_eq!((gaps[0].first_sequence, gaps[0].last_sequence), (1, 2));
        assert_eq!(gaps[0].dropped_records, 2);
        assert!(gaps[1].is_unknown());
        assert_no_silent_gap(&f, &store, &names, 4);
    }

    /// Long lines, or gaps alone, never make a batch that the sealer refuses.
    #[test]
    fn a_batch_is_written_before_it_is_too_big_to_seal() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            PipelineConfig {
                queue_capacity: 5_000,
                batch_records: 256,
                flush_interval: Duration::from_secs(3600),
            },
            &slots(),
        )
        .unwrap();
        for sequence in 0..40 {
            let mut long = record(sequence);
            long.payload = vec![b'x'; MAX_RECORD_BYTES];
            assert_eq!(running.sender.offer(long), Offer::Queued);
        }
        for sequence in 40..4_200 {
            assert_eq!(
                running.sender.offer_unknown_gap(sequence, sequence),
                Offer::Queued
            );
        }
        let sender = running.sender.clone();
        let writer = running.finish();
        assert_eq!(sender.health().refusals, 0);
        assert_eq!(writer.recorded().map(|(last, _)| last), Some(4_199));
        let names = in_sequence_order(&f, &store, &store.names());
        assert_no_silent_gap(&f, &store, &names, 4_199);
    }

    /// While a batch can't get through, no head says that the log is alive.
    #[test]
    fn no_head_is_written_while_a_batch_is_frozen() {
        let f = fixture();
        let store = Arc::new(FlakyStore {
            inner: MemoryStore::new(),
            failures: AtomicU32::new(0),
        });
        let height = Arc::new(AtomicU64::new(1_000));
        let source = Arc::clone(&height);
        let running = spawn_with_heads(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            PipelineConfig {
                flush_interval: Duration::from_millis(400),
                ..config(1)
            },
            &slots(),
            Arc::new(move || Some((source.load(Ordering::SeqCst), [0x77; 32]))),
        )
        .unwrap();
        let heads = || {
            let names = store.inner.names();
            names.iter().filter(|name| name.ends_with(".head")).count()
        };
        let until = |done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !done() {
                assert!(Instant::now() < deadline, "waited too long");
                thread::sleep(Duration::from_millis(5));
            }
        };
        running.sender.offer(record(0));
        until(&|| heads() == 1);
        // One refused put: the batch is frozen until its retry, 400 ms later.
        store.failures.store(1, Ordering::SeqCst);
        running.sender.offer(record(1));
        until(&|| running.sender.health().frozen);
        height.store(1_000_000, Ordering::SeqCst);
        running.sender.offer(record(2));
        thread::sleep(Duration::from_millis(100));
        assert!(running.sender.health().frozen);
        assert_eq!(heads(), 1, "no head while the batch waits");
        until(&|| heads() == 2);
        assert!(!running.sender.health().frozen);
        running.finish();
    }

    /// A refused unknown gap while the stream is frozen is not understated (SG61). The next hole has
    /// an unknown count, and the end is not exact, so the next start declares the whole offered range
    /// with an unknown count.
    #[test]
    fn a_refused_unknown_gap_while_frozen_is_not_understated() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        // A flush interval of an hour: the frozen batch is not retried while the test runs.
        let slow = PipelineConfig {
            queue_capacity: 64,
            batch_records: 2,
            flush_interval: Duration::from_secs(3600),
        };
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            slow,
            &slots(),
        )
        .unwrap();
        store.fail_next_put();
        for sequence in [0, 1] {
            assert_eq!(running.sender.offer(record(sequence)), Offer::Queued);
        }
        // The batch of 0 and 1 is refused and frozen; the unknown gap is refused with it.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(running.sender.offer_unknown_gap(2, 2), Offer::Queued);
        assert_eq!(running.sender.offer(record(3)), Offer::Queued);
        let _writer = running.finish();

        let read = read_marker(&marker(&f));
        assert!(!read.exact, "a refused unknown gap makes the end inexact");
        assert_eq!(read.reserved_to, Some(4), "the offered range is kept");
        let resume = resume_from(read, Stream::Stdout, 0);
        let gap = resume.gap.expect("the offered range is declared");
        assert!(
            gap.is_unknown(),
            "declared with an unknown count, never a small known one"
        );
        assert_eq!((gap.first_sequence, gap.last_sequence), (0, 3));
    }

    #[test]
    fn a_jump_in_sequence_is_declared_as_a_gap_in_the_next_batch() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        // Records 3 and 4 were dropped by the queue: the producer counted them.
        running.sender.drops.records.fetch_add(2, Ordering::Relaxed);
        running.sender.drops.bytes.fetch_add(7, Ordering::Relaxed);
        for sequence in [0, 1, 2, 5] {
            assert_eq!(running.sender.offer(record(sequence)), Offer::Queued);
        }
        let writer = running.finish();
        assert_eq!(writer.recorded().map(|(last, _)| last), Some(5));

        let names = in_sequence_order(&f, &store, &store.names());
        assert_eq!(names.len(), 2);
        let second = opened(&f, &store, &names[1]);
        assert_eq!(second.header.first_sequence, 2);
        assert_eq!(
            second
                .records
                .iter()
                .map(|r| r.sequence)
                .collect::<Vec<_>>(),
            vec![2, 5]
        );
        assert_eq!(second.gaps.len(), 1);
        assert_eq!(second.gaps[0].first_sequence, 3);
        assert_eq!(second.gaps[0].last_sequence, 4);
        assert_eq!(second.gaps[0].dropped_records, 2);
        assert_eq!(second.gaps[0].dropped_bytes, 7);
        assert_no_silent_gap(&f, &store, &names, 5);
    }

    /// A store that keeps the first put but answers it as lost, so the writer sees a refusal
    /// for a write that in fact landed.
    struct LostAnswerStore {
        inner: MemoryStore,
        lost_once: AtomicBool,
    }

    impl BatchStore for LostAnswerStore {
        fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
            self.inner.put(name, bytes)?;
            if self.lost_once.swap(false, Ordering::SeqCst) {
                return Err(ChainError::Store("the answer was lost".into()));
            }
            Ok(())
        }
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, ChainError> {
            self.inner.get(name)
        }
    }

    #[test]
    fn a_lost_answer_is_retried_with_the_same_bytes_and_leaves_one_object() {
        let f = fixture();
        let store = Arc::new(LostAnswerStore {
            inner: MemoryStore::new(),
            lost_once: AtomicBool::new(true),
        });
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        running.sender.offer(record(0));
        running.sender.offer(record(1));
        let deadline = Instant::now() + Duration::from_secs(5);
        while (running.sender.health().frozen || store.inner.names().is_empty())
            && Instant::now() < deadline
        {
            thread::sleep(FLUSH);
        }
        running.finish();

        let names = store.inner.names();
        assert_eq!(
            names.len(),
            1,
            "the same name is written again, not a second object"
        );
        let written = opened(&f, &store.inner, &names[0]);
        assert_eq!(written.records.len(), 2);
        assert!(written.gaps.is_empty());
    }

    #[test]
    fn the_retry_wait_doubles_from_the_flush_interval_and_stops_at_the_cap() {
        let flush = Duration::from_millis(100);
        assert_eq!(next_retry_delay(flush, flush), Duration::from_millis(200));
        let mut wait = flush;
        for _ in 0..20 {
            wait = next_retry_delay(wait, flush);
        }
        assert_eq!(wait, MAX_RETRY_DELAY);
        assert_eq!(next_retry_delay(Duration::ZERO, flush), flush);
    }

    #[test]
    fn a_refusal_is_visible_as_frozen_until_the_store_takes_the_bytes() {
        let f = fixture();
        let store = Arc::new(FlakyStore {
            inner: MemoryStore::new(),
            failures: AtomicU32::new(2),
        });
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        running.sender.offer(record(0));
        running.sender.offer(record(1));
        let deadline = Instant::now() + Duration::from_secs(5);
        while running.sender.health().refusals == 0 && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        assert!(running.sender.health().frozen, "a refused batch is visible");
        while (running.sender.health().frozen || store.inner.names().is_empty())
            && Instant::now() < deadline
        {
            thread::sleep(FLUSH);
        }
        assert!(!running.sender.health().frozen);
        assert_eq!(running.sender.health().refusals, 2);
        assert_eq!(
            store.inner.names().len(),
            1,
            "one object, from the same bytes"
        );
        running.finish();
    }

    fn slots() -> PipelineSlots {
        PipelineSlots::new(MAX_PIPELINES)
    }

    #[test]
    fn a_pipeline_over_the_count_is_refused_and_a_finished_one_frees_its_place() {
        let f = fixture();
        let slots = PipelineSlots::new(1);
        let first = spawn(
            writer(&f, MemoryStore::new()),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots,
        )
        .unwrap();
        let refused = spawn(
            writer(&fixture(), MemoryStore::new()),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots,
        );
        assert_eq!(refused.err(), Some(PipelineError::TooMany));
        first.finish();
        let again = spawn(
            writer(&fixture(), MemoryStore::new()),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots,
        );
        assert!(again.is_ok(), "the finished pipeline freed its place");
        again.unwrap().finish();
    }

    #[test]
    fn a_record_over_the_size_cap_is_dropped_and_counted_not_queued() {
        let f = fixture();
        let running = spawn(
            writer(&f, MemoryStore::new()),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        let mut big = record(0);
        big.payload = vec![0; MAX_RECORD_BYTES + 1];
        assert_eq!(running.sender.offer(big), Offer::Dropped);
        assert_eq!(
            running.sender.undeclared_drops(),
            (1, (MAX_RECORD_BYTES + 1) as u64)
        );
        running.finish();
    }

    #[test]
    fn a_busy_stream_retries_its_frozen_batch_on_its_own_clock() {
        // OW7: records 3 ms apart never leave the queue quiet. The lost answer must still be
        // retried, the stream must recover, and every sequence must be a record or a gap.
        let f = fixture();
        let store = Arc::new(LostAnswerStore {
            inner: MemoryStore::new(),
            lost_once: AtomicBool::new(true),
        });
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        // The first record is sealed alone; its answer is lost, so the stream freezes. Wait for
        // that observed event before the busy phase, so the freeze is certain to be in place.
        running.sender.offer(record(0));
        let deadline = Instant::now() + Duration::from_secs(5);
        while running.sender.health().refusals == 0 && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        assert!(
            running.sender.health().refusals > 0,
            "the lost answer was observed as a refusal"
        );
        // Busy phase while frozen: records keep arriving 3 ms apart. Records dropped while
        // frozen are declared by the next accepted record.
        for sequence in 1..40 {
            running.sender.offer(record(sequence));
            thread::sleep(Duration::from_millis(3));
        }
        // Wait for the observed thaw, then send records that reach the writer.
        let deadline = Instant::now() + Duration::from_secs(5);
        while running.sender.health().frozen && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        assert!(
            !running.sender.health().frozen,
            "the frozen batch was retried"
        );
        for sequence in 40..46 {
            running.sender.offer(record(sequence));
            thread::sleep(Duration::from_millis(3));
        }
        running.finish();

        let names = store.inner.names();
        assert_no_silent_gap(&f, &store.inner, &names, 45);
    }

    #[test]
    fn a_store_holding_other_bytes_at_the_next_name_stops_the_stream_as_diverged() {
        let f = fixture();
        let segment = [0x77; 16];
        let inner = MemoryStore::new();
        inner
            .put(
                &crate::observation_chain::object_name(LEASE, Stream::Stdout, &segment, 0),
                b"other chain",
            )
            .unwrap();
        let store = Arc::new(FlakyStore {
            inner,
            failures: AtomicU32::new(0),
        });
        let mut w = writer(&f, Arc::clone(&store));
        w.fix_segment_for_test(segment);
        let running = spawn(w, marker(&f), LEASE, Stream::Stdout, config(2), &slots()).unwrap();
        running.sender.offer(record(0));
        running.sender.offer(record(1));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !running.sender.health().diverged && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        assert!(running.sender.health().diverged);
        assert!(!running.sender.health().frozen);
        running.finish();
        assert_eq!(
            store
                .inner
                .get(&crate::observation_chain::object_name(
                    LEASE,
                    Stream::Stdout,
                    &[0x77; 16],
                    0
                ))
                .unwrap()
                .unwrap(),
            b"other chain",
            "the other chain's object is not overwritten"
        );
    }

    #[test]
    fn a_failing_store_is_tried_once_per_backoff_whatever_the_incoming_rate() {
        // OW7b: records arrive as fast as the producer can offer them. The store fails every
        // put, so the tries must follow the backoff, not the record rate.
        let f = fixture();
        const TRIES: u32 = 1_000;
        let store = Arc::new(FlakyStore {
            inner: MemoryStore::new(),
            failures: AtomicU32::new(TRIES),
        });
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        for sequence in 0..300 {
            running.sender.offer(record(sequence));
        }
        // Wait for the observed tries, not a fixed time: a loaded runner may start the worker late.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while TRIES - store.failures.load(Ordering::SeqCst) < 2
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        let tried = TRIES - store.failures.load(Ordering::SeqCst);
        assert!(
            tried >= 2,
            "the frozen batch is retried, tried {tried} times"
        );
        assert!(
            tried <= 12,
            "one try per backoff interval, not one per record: tried {tried} times for 300 records"
        );
        assert_eq!(running.sender.health().refusals, u64::from(tried));
        running.finish();
    }

    /// The first put is kept but answered as lost. While `open` is false, every later put is
    /// refused, so the test decides when the store takes writes again.
    struct GatedStore {
        inner: MemoryStore,
        lost_once: AtomicBool,
        open: AtomicBool,
    }

    impl BatchStore for GatedStore {
        fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
            if self.lost_once.swap(false, Ordering::SeqCst) {
                self.inner.put(name, bytes)?;
                return Err(ChainError::Store("the answer was lost".into()));
            }
            if !self.open.load(Ordering::SeqCst) {
                return Err(ChainError::Store("store is down".into()));
            }
            self.inner.put(name, bytes)
        }
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, ChainError> {
            self.inner.get(name)
        }
    }

    #[test]
    fn records_offered_while_a_batch_is_frozen_are_counted_and_stay_undeclared_until_a_later_record(
    ) {
        // Forced order, no race: the first write lands and is answered as lost, so the
        // worker is frozen. Records 2..=45 are offered while the store refuses. Each is
        // counted as dropped; none is declared while nothing later arrives.
        let f = fixture();
        let store = Arc::new(GatedStore {
            inner: MemoryStore::new(),
            lost_once: AtomicBool::new(true),
            open: AtomicBool::new(false),
        });
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        running.sender.offer(record(0));
        running.sender.offer(record(1));
        let deadline = Instant::now() + Duration::from_secs(5);
        while store.inner.names().is_empty() && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        let mut dropped_bytes = 0;
        for sequence in 2..46 {
            dropped_bytes += record(sequence).payload.len() as u64;
            running.sender.offer(record(sequence));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while running.sender.undeclared_drops().0 < 44 && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        assert_eq!(running.sender.undeclared_drops(), (44, dropped_bytes));

        // The store takes writes again. Nothing later arrives, so nothing is declared.
        store.open.store(true, Ordering::SeqCst);
        // Wait for the observed thaw, not a fixed time.
        let deadline = Instant::now() + Duration::from_secs(5);
        while running.sender.health().frozen && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        assert!(
            !running.sender.health().frozen,
            "the store took writes again and the stream thawed"
        );
        running.finish();
        assert_eq!(
            store.inner.names().len(),
            1,
            "only the first batch is stored"
        );
    }

    #[test]
    fn a_refused_batch_is_retried_with_its_own_bytes_and_never_declared_lost() {
        // Changed rule (ADR-053 OW1): a range that was attempted is never sealed again and
        // never declared lost. Its own bytes are retried until the store takes them.
        let f = fixture();
        let store = Arc::new(FlakyStore {
            inner: MemoryStore::new(),
            // The first attempt and the retries refuse; the store takes the bytes after that.
            failures: AtomicU32::new(5),
        });
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        for sequence in [0, 1] {
            running.sender.offer(record(sequence));
        }
        // The batch 0..=1 is attempted and refused; wait until the store has taken it.
        let deadline = Instant::now() + Duration::from_secs(5);
        while store.inner.names().is_empty() && Instant::now() < deadline {
            thread::sleep(FLUSH);
        }
        let names = store.inner.names();
        assert_eq!(
            names.len(),
            1,
            "the attempted batch, with no gap in its place"
        );
        let written = opened(&f, &store.inner, &names[0]);
        assert_eq!(
            written.records.len(),
            2,
            "its own records, not a declared loss"
        );
        assert!(written.gaps.is_empty());
        running.finish();
        assert_no_silent_gap(&f, &store.inner, &names, 1);
    }

    #[test]
    fn a_restart_resumes_the_chain_after_the_recorded_batch() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(8),
            &slots(),
        )
        .unwrap();
        for sequence in [0, 1] {
            running.sender.offer(record(sequence));
        }
        running.finish();

        // The Agent restarts: a new writer reads the durable state and continues.
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(8),
            &slots(),
        )
        .unwrap();
        for sequence in [0, 1, 2] {
            // 0 and 1 are repeats of the recorded batch and are skipped.
            running.sender.offer(record(sequence));
        }
        running.finish();

        let names = in_sequence_order(&f, &store, &store.names());
        assert_eq!(names.len(), 2);
        let second = opened(&f, &store, &names[1]);
        assert_eq!(second.header.first_sequence, 2);
        assert_no_silent_gap(&f, &store, &names, 2);
    }

    #[test]
    fn a_dead_store_does_not_hang_shutdown_and_the_restart_declares_the_unsealed_tail() {
        let f = fixture();
        let store = Arc::new(FlakyStore {
            inner: MemoryStore::new(),
            failures: AtomicU32::new(u32::MAX),
        });
        let started = Instant::now();
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        for sequence in 0..=4 {
            running.sender.offer(record(sequence));
        }
        running.finish();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "shutdown waited on a dead store"
        );
        assert!(store.inner.names().is_empty(), "a dead store took a batch");

        // The store comes back. The restart puts the pending batch, then declares the
        // sequences that were offered but never sealed, then carries on.
        store.failures.store(0, Ordering::SeqCst);
        let running = spawn(
            writer(&f, Arc::clone(&store)),
            marker(&f),
            LEASE,
            Stream::Stdout,
            config(2),
            &slots(),
        )
        .unwrap();
        running.sender.offer(record(5));
        running.finish();

        let names = store.inner.names();
        assert_no_silent_gap(&f, &store.inner, &names, 5);
    }

    #[test]
    fn a_statement_is_published_and_a_different_one_is_a_conflict() {
        let store = MemoryStore::new();
        publish_statement(&store, b"statement").unwrap();
        publish_statement(&store, b"statement").unwrap();
        assert!(matches!(
            publish_statement(&store, b"another"),
            Err(ChainError::Conflict(_))
        ));
        assert_eq!(store.get(STATEMENT_OBJECT).unwrap().unwrap(), b"statement");
    }
}

#[cfg(test)]
mod marker_tests {
    use super::*;

    fn temp_marker(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("marker-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join("marker")
    }

    #[test]
    fn a_clean_end_is_exact_and_an_open_run_is_not() {
        let path = temp_marker("exact");
        write_marker(&path, "open", None, Some(40)).unwrap();
        let open = read_marker(&path);
        assert!(!open.exact);
        assert_eq!(open.last_offered, None);
        assert_eq!(
            open.reserved_to,
            Some(40),
            "an open run keeps its reservation"
        );

        write_marker(&path, "closed", Some(37), None).unwrap();
        let closed = read_marker(&path);
        assert!(closed.exact);
        assert_eq!(closed.last_offered, Some(37));
    }

    #[test]
    fn the_drain_bound_writes_an_exact_end_too() {
        let path = temp_marker("bound");
        write_marker(&path, "bound", Some(12), None).unwrap();
        assert!(read_marker(&path).exact);
        assert_eq!(read_marker(&path).last_offered, Some(12));
    }

    #[test]
    fn a_missing_marker_says_nothing() {
        let path = temp_marker("missing");
        let _ = fs::remove_file(&path);
        assert_eq!(read_marker(&path), Marker::default());
    }
}
