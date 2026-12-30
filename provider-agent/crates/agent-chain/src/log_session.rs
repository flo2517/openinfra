//! The per-lease log session (ADR-053, ADR-068 Amendment 2): one granted store, and one writer
//! pipeline per stream. Nothing here waits on a store. `start_session` spawns, `offer` never
//! blocks, and `stop` closes the store first, so a waiting put settles at once, then joins the
//! workers on a thread of its own. A lease whose session cannot start has no logs; its deploy goes on.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use agent_core::observation::{DockerTime, LineStamp, Record, Stream};

use crate::granted_store::{Backoff, Expiry, GrantedStore, Putter};
use crate::observation_chain::{BatchWriter, ChainError};
use crate::observation_pipeline::{read_marker, reserve_marker, resume_from, write_marker};
use crate::observation_pipeline::{
    spawn_with_heads, HeightSource, Offer, PipelineConfig, PipelineError, PipelineSender,
    PipelineSlots, Running,
};
use crate::observation_positions::{docker_time_now, Positions, Restart};

/// Why a session did not start. The lease then has no logs, and the deploy is not affected.
#[derive(Debug)]
pub enum SessionError {
    /// A stream's writer could not be opened (its state, key or recipient is wrong).
    Writer(ChainError),
    /// A stream's pipeline could not start, most often because the Agent's slots are all taken.
    Pipeline(PipelineError),
}

/// One stream's writer and the marker file its pipeline writes at shutdown.
pub struct StreamWriter {
    pub stream: Stream,
    pub writer: BatchWriter<Arc<GrantedStore>>,
    pub marker: std::path::PathBuf,
}

/// What a session is started with: the grant's facts, the store's bounds and the pipeline's shape.
pub struct SessionSpec<P> {
    pub lease_id: u64,
    pub enabled: bool,
    pub has_grant: bool,
    pub node_count: usize,
    pub max_bytes: usize,
    pub expiry: Expiry,
    pub putter: P,
    pub backoff: Backoff,
    pub config: PipelineConfig,
    pub height: HeightSource,
}

/// How long a stop lets the workers write what is queued before the store closes (SG40). A store
/// that answers flushes well inside this; one that does not is closed after it, and its lines are lost.
pub const DRAIN_BOUND: Duration = Duration::from_secs(20);

/// A running session for one lease.
pub struct LeaseLogSession {
    /// The next sequence number of each stream (stdout, stderr, metrics). Shared by every container of the
    /// lease, so the numbers go on across containers and restarts. Each stream has its own slot,
    /// so one stream never uses up another's numbers or reservations.
    numbers: [AtomicU64; 3],
    /// The highest number each stream may issue, as the marker reserves it (SG52). Held while a
    /// number is issued, so no number goes out unreserved.
    reserved: Mutex<[u64; 3]>,
    /// Each stream's index in `numbers` and its marker file, for the bound's exact count (SG52).
    markers: Vec<(usize, std::path::PathBuf)>,
    /// Each stream's index, whether it had sealed history, and its positions at the start (SG52).
    restart: Mutex<Vec<(usize, bool, bool, Positions)>>,
    /// The restart's time: lines Docker logged up to it are not offered again without a position.
    restart_now: DockerTime,
    store: Arc<GrantedStore>,
    /// How many of this lease's pumps cannot read their container's logs right now (SG80). While it is
    /// above zero, the lease's signed heads are not issued, so a silent stream is never read as alive.
    unreadable: Arc<AtomicU32>,
    /// How many metrics samplers cannot read their container right now. It holds the metrics
    /// heads only: a log pump's silence holds the log heads, and this count holds nothing else.
    metrics_unreadable: Arc<AtomicU32>,
    running: Vec<Running<Arc<GrantedStore>>>,
    senders: Vec<(Stream, PipelineSender)>,
    ended: bool,
}

/// Starts a lease's session. `Ok(None)` means logs are off for this lease (the setting, the grant
/// or a write quorum of nodes is missing). `open_writers` gets the store and returns one writer per
/// stream. Never waits on a store.
pub fn start_session<P, F>(
    spec: SessionSpec<P>,
    slots: &PipelineSlots,
    open_writers: F,
) -> Result<Option<LeaseLogSession>, SessionError>
where
    P: Putter + 'static,
    F: FnOnce(Arc<GrantedStore>) -> Result<Vec<StreamWriter>, ChainError>,
{
    let Some(store) = GrantedStore::start(
        spec.enabled,
        spec.has_grant,
        spec.node_count,
        spec.max_bytes,
        spec.expiry,
        spec.putter,
        spec.backoff,
    ) else {
        return Ok(None);
    };
    let writers = match open_writers(Arc::clone(&store)) {
        Ok(writers) => writers,
        Err(error) => {
            store.stop();
            return Err(SessionError::Writer(error));
        }
    };
    // Where each stream resumes: after the last recorded line, or past what a killed run may have
    // issued (SG52). The pipeline declares the same range from the same marker.
    let mut numbers = [0u64; 3];
    for stream_writer in &writers {
        if let Some(index) = stream_index(stream_writer.stream) {
            let previous = read_marker(&stream_writer.marker);
            numbers[index] = resume_from(
                previous,
                stream_writer.stream,
                stream_writer.writer.next_sequence(),
            )
            .start;
        }
    }
    let markers = writers
        .iter()
        .filter_map(|stream_writer| {
            stream_index(stream_writer.stream).map(|index| (index, stream_writer.marker.clone()))
        })
        .collect();
    let restart = writers
        .iter()
        .filter_map(|stream_writer| {
            stream_index(stream_writer.stream).map(|index| {
                (
                    index,
                    stream_writer.writer.recorded_last().is_some(),
                    stream_writer.writer.positions_known(),
                    stream_writer.writer.positions().clone(),
                )
            })
        })
        .collect();
    let restart_now = docker_time_now();
    let unreadable = Arc::new(AtomicU32::new(0));
    let metrics_unreadable = Arc::new(AtomicU32::new(0));
    let log_height = gated_height(Arc::clone(&unreadable), Arc::clone(&spec.height));
    let metrics_height = gated_height(Arc::clone(&metrics_unreadable), Arc::clone(&spec.height));
    let mut session = LeaseLogSession {
        unreadable,
        metrics_unreadable,
        numbers: [
            AtomicU64::new(numbers[0]),
            AtomicU64::new(numbers[1]),
            AtomicU64::new(numbers[2]),
        ],
        reserved: Mutex::new(numbers),
        markers,
        restart: Mutex::new(restart),
        restart_now,
        store,
        running: Vec::new(),
        senders: Vec::new(),
        ended: false,
    };
    let metrics_slots = slots.for_metrics();
    for stream_writer in writers {
        let stream = stream_writer.stream;
        // Metrics come last and may fail alone: the log streams are never ended for them.
        let (height, stream_slots) = if stream == Stream::Metrics {
            (Arc::clone(&metrics_height), &metrics_slots)
        } else {
            (Arc::clone(&log_height), slots)
        };
        match spawn_with_heads(
            stream_writer.writer,
            stream_writer.marker,
            spec.lease_id,
            stream,
            spec.config,
            stream_slots,
            height,
        ) {
            Ok(running) => {
                session.senders.push((stream, running.sender.clone()));
                session.running.push(running);
            }
            Err(error) if stream == Stream::Metrics => {
                tracing::warn!(%error, "tenant metrics: the stream did not start; the logs go on");
                session.markers.retain(|(index, _)| *index != 2);
                session
                    .restart
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .retain(|(index, _, _, _)| *index != 2);
            }
            Err(error) => {
                session.stop();
                return Err(SessionError::Pipeline(error));
            }
        }
    }
    // The reservations of this run are written once the pipelines are running: from here each
    // stream's numbers below the marker's reservation are the only ones this run may issue (SG52).
    for (index, path) in session.markers.clone() {
        let start = session.numbers[index].load(Ordering::SeqCst);
        if let Err(error) = reserve_marker(&path, start) {
            if Some(index) == stream_index(Stream::Metrics) {
                // Metrics may fail alone here too: no number and no sample goes out, and the
                // metrics heads stay held for this session, so the silence is visible.
                tracing::warn!(%error, "tenant metrics: the first numbers were not reserved; the logs go on");
                session.note_metrics_unreadable();
                session.markers.retain(|(i, _)| *i != index);
                session.senders.retain(|(s, _)| *s != Stream::Metrics);
                continue;
            }
            session.stop();
            return Err(SessionError::Writer(error));
        }
        session.reserved.lock().unwrap_or_else(|p| p.into_inner())[index] = start;
    }
    Ok(Some(session))
}

/// How many numbers one reservation covers (SG52). A kill loses at most this many issued numbers
/// beyond what was sealed, all declared in one unknown-count gap.
const RESERVE_BLOCK: u64 = 256;

/// The slot of a stream in a session's numbers: stdout 0, stderr 1, metrics 2. A stream without a
/// slot cannot be numbered by the session.
fn stream_index(stream: Stream) -> Option<usize> {
    match stream {
        Stream::Stdout => Some(0),
        Stream::Stderr => Some(1),
        Stream::Metrics => Some(2),
    }
}

/// The height source the lease's heads read, gated by the unreadable count (SG80): no height while a
/// pump cannot read its container's logs, so no head is signed for the lease then.
pub fn gated_height(unreadable: Arc<AtomicU32>, inner: HeightSource) -> HeightSource {
    Arc::new(move || {
        if unreadable.load(Ordering::SeqCst) > 0 {
            None
        } else {
            inner()
        }
    })
}

impl LeaseLogSession {
    /// A pump reports that its container's logs cannot be read (SG80).
    pub fn note_unreadable(&self) {
        self.unreadable.fetch_add(1, Ordering::SeqCst);
    }

    /// A pump that reported unreadable logs reads again, or ends (SG80).
    pub fn note_readable(&self) {
        let _ = self
            .unreadable
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_sub(1))
            });
    }

    /// Whether the lease's heads are held because a container's logs cannot be read (SG80).
    pub fn heads_held(&self) -> bool {
        self.unreadable.load(Ordering::SeqCst) > 0
    }

    /// A metrics sampler reports that it cannot read its container right now.
    pub fn note_metrics_unreadable(&self) {
        self.metrics_unreadable.fetch_add(1, Ordering::SeqCst);
    }

    /// A metrics sampler that reported unreadable reads again.
    pub fn note_metrics_readable(&self) {
        let _ = self
            .metrics_unreadable
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_sub(1))
            });
    }

    /// Whether the metrics heads are held because the sampler cannot read its container.
    pub fn metrics_heads_held(&self) -> bool {
        self.metrics_unreadable.load(Ordering::SeqCst) > 0
    }

    /// Whether this session has a metrics stream open, so a sampler should feed it.
    pub fn metrics_open(&self) -> bool {
        self.senders
            .iter()
            .any(|(stream, _)| *stream == Stream::Metrics)
    }

    /// Numbers one line of a stream with the session's next sequence and queues it. Returns the number
    /// given, or `None` for a stream that carries no logs. The number is taken before the queue is tried,
    /// so a line the queue drops leaves a hole the pipeline declares, never a repeat.
    pub fn offer_line(
        &self,
        stream: Stream,
        received_at_ms: u64,
        stamp: Option<LineStamp>,
        payload: Vec<u8>,
    ) -> Option<u64> {
        // Metrics are records, not lines: they are numbered by `offer_numbered`.
        if stream == Stream::Metrics {
            return None;
        }
        let index = stream_index(stream)?;
        let sequence = self.take_number(index)?;
        let record = Record {
            stream,
            sequence,
            received_at_ms,
            payload,
        };
        let _ = match self.senders.iter().find(|(s, _)| *s == stream) {
            Some((_, sender)) => sender.offer_stamped(record, stamp),
            None => Offer::Dropped,
        };
        Some(sequence)
    }

    /// Numbers one record of a stream with its own next sequence and queues it, with no Docker time.
    /// Returns the number given, or `None` when the number cannot be reserved. As with `offer_line`, a
    /// record the queue drops leaves a hole the pipeline declares, never a repeat.
    pub fn offer_numbered(
        &self,
        stream: Stream,
        received_at_ms: u64,
        payload: Vec<u8>,
    ) -> Option<u64> {
        // Only metrics are numbered without a line's Docker time: a log line needs its position.
        if stream != Stream::Metrics {
            return None;
        }
        let index = stream_index(stream)?;
        let sequence = self.take_number(index)?;
        let record = Record {
            stream,
            sequence,
            received_at_ms,
            payload,
        };
        let _ = match self.senders.iter().find(|(s, _)| *s == stream) {
            Some((_, sender)) => sender.offer(record),
            None => Offer::Dropped,
        };
        Some(sequence)
    }

    /// Issues the next number of a stream, reserving a block first when the marker has none left.
    /// None when the reservation cannot be written: no number is used then.
    fn take_number(&self, index: usize) -> Option<u64> {
        let mut reserved = self.reserved.lock().ok()?;
        let sequence = self.numbers[index].load(Ordering::SeqCst);
        if sequence >= reserved[index] {
            let path = self
                .markers
                .iter()
                .find(|(i, _)| *i == index)
                .map(|(_, path)| path)?;
            let to = sequence.saturating_add(RESERVE_BLOCK);
            reserve_marker(path, to).ok()?;
            reserved[index] = to;
        }
        self.numbers[index].store(sequence + 1, Ordering::SeqCst);
        Some(sequence)
    }

    /// How a container's stream resumes after a restart (SG52): from its own last sealed line, from
    /// the start when the stream never sealed anything, or as a gap when no position is known.
    pub fn restart_for(&self, stream: Stream, container: &str) -> Restart {
        // Metrics come from no container's log, so no container has a position in them.
        if stream == Stream::Metrics {
            return Restart::Gap;
        }
        let Some(index) = stream_index(stream) else {
            return Restart::Gap;
        };
        let Ok(restart) = self.restart.lock() else {
            return Restart::Gap;
        };
        match restart.iter().find(|(i, _, _, _)| *i == index) {
            // No sealed history: every line is new.
            Some((_, false, _, _)) => Restart::Fresh,
            // History, but the positions could not be read: the container's place is unknown.
            Some((_, true, false, _)) => Restart::Gap,
            // The positions were read: a container with no entry never sealed a line (SG60), so it
            // is offered from its first line.
            Some((_, true, true, positions)) => match positions.get(container) {
                Some(at) => Restart::From(at.clone()),
                None => Restart::Fresh,
            },
            None => Restart::Gap,
        }
    }

    /// How many numbers a stream has issued so far, gaps included (SG59).
    pub fn issued(&self, stream: Stream) -> u64 {
        stream_index(stream).map_or(0, |index| self.numbers[index].load(Ordering::SeqCst))
    }

    /// The restart's time (SG52).
    pub fn restart_now(&self) -> DockerTime {
        self.restart_now
    }

    /// Declares one gap of unknown size, on one reserved number of a stream (SG52). Its number is
    /// the next one, so the lines after it carry on in order. False when it could not be queued.
    pub fn declare_gap(&self, stream: Stream) -> bool {
        let Some(index) = stream_index(stream) else {
            return false;
        };
        let Some(sequence) = self.take_number(index) else {
            return false;
        };
        match self.senders.iter().find(|(s, _)| *s == stream) {
            Some((_, sender)) => sender.offer_unknown_gap(sequence, sequence) == Offer::Queued,
            None => false,
        }
    }

    /// Queues one record on its stream's pipeline, without waiting. A full or closed queue drops it.
    pub fn offer(&self, record: Record) -> Offer {
        match self
            .senders
            .iter()
            .find(|(stream, _)| *stream == record.stream)
        {
            Some((_, sender)) => sender.offer(record),
            None => Offer::Dropped,
        }
    }

    /// The store's queue state: queued objects, queued bytes, gaps and the last gap.
    pub fn snapshot(&self) -> (usize, usize, u64, Option<String>) {
        self.store.snapshot()
    }

    /// Ends the session without waiting. The workers write what is queued, on a thread of their
    /// own, for up to `DRAIN_BOUND` (SG40); then the store closes, so anything still waiting on it
    /// settles (SG34, SG36). Dropping a session ends it the same way (SG42).
    pub fn stop(mut self) {
        self.end();
    }

    fn end(&mut self) {
        if self.ended {
            return;
        }
        self.ended = true;
        let running = std::mem::take(&mut self.running);
        let store = Arc::clone(&self.store);
        // What each stream offered, written if the bound cuts the drain (SG52): the exact count.
        let bound_marks: Vec<(std::path::PathBuf, Option<u64>)> = self
            .markers
            .iter()
            .map(|(index, path)| {
                let next = self.numbers[*index].load(Ordering::SeqCst);
                (path.clone(), next.checked_sub(1))
            })
            .collect();
        thread::spawn(move || {
            let (done_tx, done_rx) = mpsc::channel::<()>();
            thread::spawn(move || {
                for pipeline in running {
                    let _ = pipeline.finish();
                }
                let _ = done_tx.send(());
            });
            if done_rx.recv_timeout(DRAIN_BOUND).is_err() {
                for (path, last) in &bound_marks {
                    if let Err(error) = write_marker(path, "bound", *last, None) {
                        tracing::warn!(%error, "tenant logs: the bound's marker was not written");
                    }
                }
            }
            store.stop();
        });
    }
}

impl Drop for LeaseLogSession {
    fn drop(&mut self) {
        self.end();
    }
}

/// The claim a `begin` hands out. Only the holder of the current ticket may attach or report a
/// failed start (SG46): a start that was ended and begun again cannot take the new one's slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket(u64);

/// One workload's slot: its session is starting under a ticket, or running.
enum Slot<T> {
    Starting(Ticket),
    Running(T),
}

/// The running sessions, keyed by workload, in memory. A stop ends a workload's session by its
/// workload id, so it holds even when the lease record cannot be read. A stop during a start
/// removes the slot, so the session that starts after it is handed back to be stopped.
pub struct SessionRegistry<T> {
    inner: Mutex<RegistryState<T>>,
}

struct RegistryState<T> {
    slots: HashMap<String, Slot<T>>,
    next: u64,
}

impl<T> Default for SessionRegistry<T> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(RegistryState {
                slots: HashMap::new(),
                next: 0,
            }),
        }
    }
}

impl<T> SessionRegistry<T> {
    /// Claims a workload's slot before its session starts. `None` when it already has one.
    pub fn begin(&self, workload: &str) -> Option<Ticket> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.slots.contains_key(workload) {
            return None;
        }
        state.next += 1;
        let ticket = Ticket(state.next);
        state
            .slots
            .insert(workload.to_string(), Slot::Starting(ticket));
        Some(ticket)
    }

    /// Attaches a started session under its ticket. Returns it back when the slot is no longer
    /// this ticket's (the workload ended meanwhile, or never began), so the caller stops it.
    pub fn attach(&self, workload: &str, ticket: Ticket, session: T) -> Option<T> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.slots.get(workload) {
            Some(Slot::Starting(current)) if *current == ticket => {
                state
                    .slots
                    .insert(workload.to_string(), Slot::Running(session));
                None
            }
            _ => Some(session),
        }
    }

    /// A start that failed gives its slot back, so a later deploy may begin again (SG46). Only the
    /// current ticket's slot is cleared; a slot another start has since claimed is left alone.
    pub fn fail(&self, workload: &str, ticket: Ticket) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if matches!(state.slots.get(workload), Some(Slot::Starting(current)) if *current == ticket)
        {
            state.slots.remove(workload);
        }
    }

    /// Ends a workload. Returns its running session for the caller to stop. A session still
    /// starting loses its slot, so it is handed back when it attaches.
    /// The keys of the running sessions (not the ones still starting).
    pub fn running_keys(&self) -> Vec<String> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .slots
            .iter()
            .filter(|(_, slot)| matches!(slot, Slot::Running(_)))
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Looks at a running session without taking it out. `None` when no session runs under `workload`.
    pub fn with_running<R>(&self, workload: &str, look: impl FnOnce(&T) -> R) -> Option<R> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.slots.get(workload) {
            Some(Slot::Running(session)) => Some(look(session)),
            _ => None,
        }
    }

    pub fn end(&self, workload: &str) -> Option<T> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.slots.remove(workload) {
            Some(Slot::Running(session)) => Some(session),
            Some(Slot::Starting(_)) | None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observation_pipeline::{Marker, Resume};
    use crate::observation_positions::Restart;
    use agent_core::observation::GapRecord;
    use agent_core::observation::{DockerTime, LineStamp};
    use std::time::{Duration, Instant};

    use agent_core::composite::{CompositeKeyPair, ParamSet};

    use crate::hybridkem::generate_keypair;
    use crate::observation_chain::create_stream;
    use crate::observation_pipeline::PipelineSlots;
    use agent_storage::client::GrantedRefusal;

    const GENESIS: [u8; 32] = [0x33; 32];
    const LEASE: u64 = 42;

    /// A storage node that never answers: every put waits for ever.
    struct NeverAnswers;

    #[async_trait::async_trait]
    impl Putter for NeverAnswers {
        async fn put_object(&self, _: &str, _: &[u8]) -> Result<(), GrantedRefusal> {
            std::future::pending().await
        }
    }

    fn backoff() -> Backoff {
        Backoff {
            min: Duration::from_millis(1),
            max: Duration::from_millis(5),
        }
    }

    fn config() -> PipelineConfig {
        PipelineConfig {
            queue_capacity: 64,
            batch_records: 2,
            flush_interval: Duration::from_millis(5),
        }
    }

    /// A store that takes every object at once, so batches are sealed and recorded.
    struct Accepts;

    #[async_trait::async_trait]
    impl Putter for Accepts {
        async fn put_object(&self, _: &str, _: &[u8]) -> Result<(), GrantedRefusal> {
            Ok(())
        }
    }

    fn spec<P: Putter>(enabled: bool, has_grant: bool, putter: P) -> SessionSpec<P> {
        SessionSpec {
            lease_id: LEASE,
            enabled,
            has_grant,
            node_count: 3,
            max_bytes: 1 << 20,
            expiry: Expiry {
                height: 1_000,
                finalized: Arc::new(|| Some(10)),
            },
            putter,
            backoff: backoff(),
            config: config(),
            height: Arc::new(|| None),
        }
    }

    fn record(stream: Stream, sequence: u64) -> Record {
        Record {
            stream,
            sequence,
            received_at_ms: 1_000 + sequence,
            payload: format!("line {sequence}").into_bytes(),
        }
    }

    #[test]
    fn a_workload_has_one_slot_and_a_stop_returns_its_running_session() {
        let registry: SessionRegistry<u32> = SessionRegistry::default();
        let ticket = registry.begin("w1").expect("the first begin");
        assert!(registry.begin("w1").is_none(), "one slot per workload");
        assert_eq!(registry.attach("w1", ticket, 7), None);
        assert_eq!(registry.end("w1"), Some(7));
        assert_eq!(registry.end("w1"), None, "a second stop has nothing to end");
    }

    #[test]
    fn a_stop_during_the_start_stops_the_session_when_it_attaches() {
        let registry: SessionRegistry<u32> = SessionRegistry::default();
        let ticket = registry.begin("w1").expect("begin");
        assert_eq!(registry.end("w1"), None);
        assert_eq!(
            registry.attach("w1", ticket, 9),
            Some(9),
            "the session that starts after the stop is handed back to be stopped"
        );
        assert!(
            registry.begin("w1").is_some(),
            "a later deploy of the same workload may begin again"
        );
    }

    #[test]
    fn an_attach_for_a_workload_that_never_began_is_handed_back() {
        let registry: SessionRegistry<u32> = SessionRegistry::default();
        let stale = {
            let other: SessionRegistry<u32> = SessionRegistry::default();
            other.begin("w9").expect("begin")
        };
        assert_eq!(registry.attach("w9", stale, 3), Some(3));
    }

    #[test]
    fn a_failed_start_frees_its_slot() {
        // SG46: a start that fails (no session, or an error) must not hold its slot for ever.
        let registry: SessionRegistry<u32> = SessionRegistry::default();
        let ticket = registry.begin("w1").expect("begin");
        registry.fail("w1", ticket);
        assert!(registry.begin("w1").is_some(), "the slot is free again");
    }

    #[test]
    fn a_begin_after_an_end_is_not_taken_by_the_first_start() {
        // SG46: the first start is still running when the workload ends and begins again. The
        // first start's attach and failure must not touch the new start's slot.
        let registry: SessionRegistry<u32> = SessionRegistry::default();
        let first = registry.begin("w1").expect("begin");
        assert_eq!(registry.end("w1"), None);
        let second = registry.begin("w1").expect("second begin");
        assert_eq!(
            registry.attach("w1", first, 1),
            Some(1),
            "the first start's session is stopped, not given the new slot"
        );
        registry.fail("w1", first);
        assert_eq!(registry.attach("w1", second, 2), None);
        assert_eq!(registry.end("w1"), Some(2));
    }

    #[test]
    fn logs_are_off_without_the_setting_or_a_grant() {
        let slots = PipelineSlots::new(4);
        let off = start_session(spec(false, true, NeverAnswers), &slots, |_| Ok(Vec::new()));
        assert!(off.unwrap().is_none());
        let no_grant = start_session(spec(true, false, NeverAnswers), &slots, |_| Ok(Vec::new()));
        assert!(no_grant.unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_store_that_never_answers_holds_neither_the_deploy_nor_the_stop() {
        let dir = tempfile::tempdir().unwrap();
        create_stream(dir.path(), LEASE, Stream::Stdout).unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let slots = PipelineSlots::new(4);

        let started = Instant::now();
        let session = start_session(spec(true, true, NeverAnswers), &slots, |store| {
            let writer = BatchWriter::open(
                store,
                dir.path().to_path_buf(),
                true,
                recipient.clone(),
                GENESIS,
                Arc::clone(&signer),
            )?;
            Ok(vec![StreamWriter {
                stream: Stream::Stdout,
                writer,
                marker: dir.path().join("marker"),
            }])
        })
        .unwrap()
        .unwrap();

        // The producer never blocks: a full queue drops the record, and that is all it does.
        for sequence in 0..200 {
            let _ = session.offer(record(Stream::Stdout, sequence));
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "starting and offering must not wait on the store"
        );

        let stopping = Instant::now();
        session.stop();
        assert!(
            stopping.elapsed() < Duration::from_secs(1),
            "stop must not wait on the store"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_writer_that_cannot_open_ends_the_session_with_no_logs() {
        let slots = PipelineSlots::new(4);
        let result = start_session(spec(true, true, NeverAnswers), &slots, |_| {
            Err(ChainError::NoState)
        });
        assert!(matches!(result, Err(SessionError::Writer(_))));
    }

    /// SG52: the lines of a lease's stream are numbered by the session, so a second container's lines
    /// continue the first's. Restarting at zero per container made the pipeline drop them silently.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lines_of_successive_containers_are_numbered_on_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        create_stream(dir.path(), LEASE, Stream::Stdout).unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let slots = PipelineSlots::new(4);
        let session = start_session(spec(true, true, NeverAnswers), &slots, |store| {
            let writer = BatchWriter::open(
                store,
                dir.path().to_path_buf(),
                true,
                recipient.clone(),
                GENESIS,
                Arc::clone(&signer),
            )?;
            Ok(vec![StreamWriter {
                stream: Stream::Stdout,
                writer,
                marker: dir.path().join("marker"),
            }])
        })
        .unwrap()
        .unwrap();

        let mut numbers = Vec::new();
        for (container_lines, _) in [(20u64, 0), (15, 0), (25, 0)] {
            for _ in 0..container_lines {
                numbers.push(
                    session
                        .offer_line(Stream::Stdout, 1_000, None, b"line".to_vec())
                        .unwrap(),
                );
            }
        }
        let expected: Vec<u64> = (0..60).collect();
        assert_eq!(
            numbers, expected,
            "one unbroken run of numbers across the containers"
        );
        assert_eq!(
            session.offer_line(Stream::Metrics, 1_000, None, Vec::new()),
            None
        );
        session.stop();
    }

    #[tokio::test]
    async fn a_block_is_reserved_before_its_first_number_goes_out() {
        let dir = tempfile::tempdir().unwrap();
        create_stream(dir.path(), LEASE, Stream::Stdout).unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let slots = PipelineSlots::new(4);
        let marker = dir.path().join("marker");
        let session = start_session(spec(true, true, NeverAnswers), &slots, |store| {
            let writer = BatchWriter::open(
                store,
                dir.path().to_path_buf(),
                true,
                recipient.clone(),
                GENESIS,
                Arc::clone(&signer),
            )?;
            Ok(vec![StreamWriter {
                stream: Stream::Stdout,
                writer,
                marker: marker.clone(),
            }])
        })
        .unwrap()
        .unwrap();
        assert_eq!(read_marker(&marker).reserved_to, Some(0));
        session.offer_line(Stream::Stdout, 1_000, None, b"one".to_vec());
        assert_eq!(read_marker(&marker).reserved_to, Some(256));
        for _ in 0..300 {
            session.offer_line(Stream::Stdout, 1_000, None, b"more".to_vec());
        }
        assert_eq!(read_marker(&marker).reserved_to, Some(512));
        session.stop();
    }

    #[test]
    fn a_clean_end_resumes_after_its_last_offered_line_with_an_exact_count() {
        let previous = Marker {
            exact: true,
            last_offered: Some(19),
            reserved_to: None,
        };
        let resume = resume_from(previous, Stream::Stdout, 15);
        assert_eq!(resume.start, 20);
        assert_eq!(
            resume.gap,
            Some(GapRecord {
                stream: Stream::Stdout,
                first_sequence: 15,
                last_sequence: 19,
                dropped_records: 5,
                dropped_bytes: 0,
            })
        );
    }

    #[test]
    fn a_killed_run_resumes_past_its_reservation_with_an_unknown_gap() {
        let previous = Marker {
            exact: false,
            last_offered: None,
            reserved_to: Some(256),
        };
        let resume = resume_from(previous, Stream::Stdout, 200);
        assert_eq!(resume.start, 256);
        let gap = resume.gap.expect("the reserved range is declared");
        assert!(gap.is_unknown());
        assert_eq!((gap.first_sequence, gap.last_sequence), (200, 255));
    }

    #[test]
    fn a_killed_run_with_nothing_reserved_beyond_the_chain_has_no_gap() {
        let previous = Marker {
            exact: false,
            last_offered: None,
            reserved_to: Some(200),
        };
        let resume = resume_from(previous, Stream::Stdout, 200);
        assert_eq!(
            resume,
            Resume {
                start: 200,
                gap: None
            }
        );
    }

    fn open_on(
        dir: &std::path::Path,
        recipient: &crate::hybridkem::PublicKey,
        signer: &Arc<CompositeKeyPair>,
    ) -> LeaseLogSession {
        let slots = PipelineSlots::new(4);
        for _ in 0..200 {
            let attempt = start_session(spec(true, true, Accepts), &slots, |store| {
                let writer = BatchWriter::open(
                    store,
                    dir.to_path_buf(),
                    true,
                    recipient.clone(),
                    GENESIS,
                    Arc::clone(signer),
                )?;
                Ok(vec![StreamWriter {
                    stream: Stream::Stdout,
                    writer,
                    marker: dir.join("marker"),
                }])
            });
            match attempt {
                Ok(Some(session)) => return session,
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        panic!("the folder never reopened");
    }

    fn stamped(container: &str, seconds: i64) -> Option<LineStamp> {
        Some(LineStamp {
            container: Arc::from(container),
            time: DockerTime { seconds, nanos: 0 },
        })
    }

    /// Writes three stamped lines of "c1" and ends the run, so a restart has positions to read.
    async fn a_run_with_c1_lines(dir: &std::path::Path) {
        create_stream(dir, LEASE, Stream::Stdout).unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let session = open_on(dir, &recipient, &signer);
        session.offer_line(Stream::Stdout, 1_000, stamped("c1", 10), b"a".to_vec());
        session.offer_line(Stream::Stdout, 1_000, stamped("c1", 10), b"b".to_vec());
        session.offer_line(Stream::Stdout, 1_000, stamped("c1", 11), b"c".to_vec());
        session.stop();
        // The run's end is written in the background; reopening the folder waits until it is.
        open_on(dir, &recipient, &signer).stop();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_resumes_each_container_from_its_own_position() {
        let dir = tempfile::tempdir().unwrap();
        a_run_with_c1_lines(dir.path()).await;
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let session = open_on(dir.path(), &recipient, &signer);
        match session.restart_for(Stream::Stdout, "c1") {
            Restart::From(at) => {
                assert_eq!(
                    at.time,
                    DockerTime {
                        seconds: 11,
                        nanos: 0
                    }
                );
                assert_eq!(at.count, 1);
            }
            other => panic!("expected the position, got {other:?}"),
        }
        assert_eq!(
            session.restart_for(Stream::Stdout, "c2"),
            Restart::Fresh,
            "the positions were read and c2 never sealed a line, so it is offered from its first line (SG60)"
        );
        session.stop();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_or_truncated_position_file_makes_every_container_a_gap() {
        for damage in ["delete", "truncate"] {
            let dir = tempfile::tempdir().unwrap();
            a_run_with_c1_lines(dir.path()).await;
            let path = dir
                .path()
                .join(crate::observation_positions::POSITIONS_FILE);
            match damage {
                "delete" => std::fs::remove_file(&path).unwrap(),
                _ => {
                    let bytes = std::fs::read(&path).unwrap();
                    std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
                }
            }
            let (recipient, _secret) = generate_keypair().unwrap();
            let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
            let session = open_on(dir.path(), &recipient, &signer);
            assert_eq!(
                session.restart_for(Stream::Stdout, "c1"),
                Restart::Gap,
                "{damage}: the container is a gap, not a guess"
            );
            session.stop();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stream_that_never_sealed_starts_fresh() {
        let dir = tempfile::tempdir().unwrap();
        create_stream(dir.path(), LEASE, Stream::Stdout).unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let session = open_on(dir.path(), &recipient, &signer);
        assert_eq!(session.restart_for(Stream::Stdout, "c1"), Restart::Fresh);
        session.stop();
    }

    /// Creates each stream's folder and state, as the lease's first run does.
    fn prepare_streams(dir: &std::path::Path, streams: &[Stream]) {
        for stream in streams {
            create_stream(&dir.join(stream.as_str()), LEASE, *stream).unwrap();
        }
    }

    /// Opens a session with one writer per stream, each in its own folder with its own marker. Waits
    /// for an earlier run's end, as `open_on` does.
    fn open_streams(
        dir: &std::path::Path,
        streams: &[Stream],
        recipient: &crate::hybridkem::PublicKey,
        signer: &Arc<CompositeKeyPair>,
    ) -> LeaseLogSession {
        let slots = PipelineSlots::new(8);
        // A stopped session releases its streams when its workers have written the queued records
        // (stop drains the queue, so the delay grows with the backlog: about 0.7 s for these 300 metrics
        // numbers on an idle runner, about 1.7 s under CPU load). It is a drain, not a lost stream.
        for _ in 0..3000 {
            let attempt = start_session(spec(true, true, Accepts), &slots, |store| {
                streams
                    .iter()
                    .map(|&stream| {
                        let writer = BatchWriter::open(
                            Arc::clone(&store),
                            dir.join(stream.as_str()),
                            true,
                            recipient.clone(),
                            GENESIS,
                            Arc::clone(signer),
                        )?;
                        Ok(StreamWriter {
                            stream,
                            writer,
                            marker: dir.join(format!("marker-{}", stream.as_str())),
                        })
                    })
                    .collect()
            });
            match attempt {
                Ok(Some(session)) => return session,
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        panic!("the streams never reopened");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_state_written_before_metrics_restores_both_log_streams_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let logs = [Stream::Stdout, Stream::Stderr];
        prepare_streams(dir.path(), &logs);
        // The run before this change: two log streams, and no metrics folder.
        let session = open_streams(dir.path(), &logs, &recipient, &signer);
        session.offer_line(Stream::Stdout, 1_000, stamped("c1", 10), b"a".to_vec());
        session.offer_line(Stream::Stdout, 1_000, stamped("c1", 10), b"b".to_vec());
        session.offer_line(Stream::Stdout, 1_000, stamped("c1", 11), b"c".to_vec());
        session.offer_line(Stream::Stderr, 1_000, None, b"x".to_vec());
        session.offer_line(Stream::Stderr, 1_000, None, b"y".to_vec());
        session.stop();
        open_streams(dir.path(), &logs, &recipient, &signer).stop();

        // The run after this change: metrics has its folder and its writer too.
        let all = [Stream::Stdout, Stream::Stderr, Stream::Metrics];
        prepare_streams(dir.path(), &[Stream::Metrics]);
        let session = open_streams(dir.path(), &all, &recipient, &signer);
        assert_eq!(
            session.issued(Stream::Stdout),
            3,
            "stdout goes on after its last line"
        );
        assert_eq!(
            session.issued(Stream::Stderr),
            2,
            "stderr goes on after its last line"
        );
        assert_eq!(
            session.issued(Stream::Metrics),
            0,
            "metrics starts at its own first position"
        );
        match session.restart_for(Stream::Stdout, "c1") {
            Restart::From(at) => {
                assert_eq!(
                    at.time,
                    DockerTime {
                        seconds: 11,
                        nanos: 0
                    }
                );
                assert_eq!(at.count, 1);
            }
            other => panic!("expected the stdout position, got {other:?}"),
        }
        session.stop();
        open_streams(dir.path(), &all, &recipient, &signer).stop();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn metrics_numbers_never_use_up_a_log_streams_reservation() {
        let dir = tempfile::tempdir().unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let all = [Stream::Stdout, Stream::Stderr, Stream::Metrics];
        prepare_streams(dir.path(), &all);
        let session = open_streams(dir.path(), &all, &recipient, &signer);
        for _ in 0..300 {
            assert!(session
                .offer_numbered(Stream::Metrics, 1_000, b"m".to_vec())
                .is_some());
        }
        assert_eq!(
            session.offer_line(Stream::Stdout, 1_000, None, b"a".to_vec()),
            Some(0),
            "stdout starts at its own first number"
        );
        assert_eq!(session.issued(Stream::Metrics), 300);
        assert_eq!(session.issued(Stream::Stdout), 1);
        assert_eq!(session.issued(Stream::Stderr), 0);
        // 300 metrics numbers cross one block boundary: two blocks reserved for metrics, one for stdout.
        assert_eq!(
            read_marker(&dir.path().join("marker-metrics")).reserved_to,
            Some(512)
        );
        assert_eq!(
            read_marker(&dir.path().join("marker-stdout")).reserved_to,
            Some(256)
        );
        session.stop();
        open_streams(dir.path(), &all, &recipient, &signer).stop();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn offer_numbered_takes_only_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let all = [Stream::Stdout, Stream::Stderr, Stream::Metrics];
        prepare_streams(dir.path(), &all);
        let session = open_streams(dir.path(), &all, &recipient, &signer);
        assert_eq!(
            session.offer_numbered(Stream::Stdout, 1_000, b"a".to_vec()),
            None,
            "a log line needs its Docker time, so it is not numbered here"
        );
        assert_eq!(
            session.issued(Stream::Stdout),
            0,
            "the refused line used no number"
        );
        assert_eq!(
            session.offer_numbered(Stream::Metrics, 1_000, b"m".to_vec()),
            Some(0)
        );
        session.stop();
        open_streams(dir.path(), &all, &recipient, &signer).stop();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_metrics_stream_that_cannot_start_leaves_the_logs_running() {
        let dir = tempfile::tempdir().unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let all = [Stream::Stdout, Stream::Metrics];
        prepare_streams(dir.path(), &all);
        // One slot for the logs, and half of it, none, for metrics: the metrics pipeline cannot start.
        let slots = PipelineSlots::new(1);
        let session = start_session(spec(true, true, Accepts), &slots, |store| {
            all.iter()
                .map(|&stream| {
                    let writer = BatchWriter::open(
                        Arc::clone(&store),
                        dir.path().join(stream.as_str()),
                        true,
                        recipient.clone(),
                        GENESIS,
                        Arc::clone(&signer),
                    )?;
                    Ok(StreamWriter {
                        stream,
                        writer,
                        marker: dir.path().join(format!("marker-{}", stream.as_str())),
                    })
                })
                .collect()
        })
        .expect("the session starts: its logs need no metrics")
        .expect("logs are on");
        assert!(!session.metrics_open(), "the metrics stream did not start");
        assert_eq!(
            session.offer_numbered(Stream::Metrics, 1_000, b"m".to_vec()),
            None,
            "nothing numbers a stream that did not start"
        );
        assert_eq!(
            session.offer_line(Stream::Stdout, 1_000, None, b"a".to_vec()),
            Some(0),
            "the log line is still numbered"
        );
        session.stop();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_leases_metrics_never_take_the_slot_of_another_leases_logs() {
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let all = [Stream::Stdout, Stream::Stderr, Stream::Metrics];
        // Four slots: the log streams of two leases.
        let slots = PipelineSlots::new(4);
        let mut sessions = Vec::new();
        for lease in ["first", "second"] {
            let dir = tempfile::tempdir().unwrap();
            prepare_streams(dir.path(), &all);
            let session = start_session(spec(true, true, Accepts), &slots, |store| {
                all.iter()
                    .map(|&stream| {
                        Ok(StreamWriter {
                            stream,
                            writer: BatchWriter::open(
                                Arc::clone(&store),
                                dir.path().join(stream.as_str()),
                                true,
                                recipient.clone(),
                                GENESIS,
                                Arc::clone(&signer),
                            )?,
                            marker: dir.path().join(format!("marker-{}", stream.as_str())),
                        })
                    })
                    .collect()
            });
            let session = match session {
                Ok(Some(session)) => session,
                Ok(None) => panic!("logs are on"),
                Err(error) => panic!("the {lease} lease lost its logs: {error:?}"),
            };
            sessions.push((session, dir));
        }
        for (session, _dir) in sessions {
            session.stop();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_metrics_marker_that_cannot_be_written_leaves_the_logs_running() {
        let dir = tempfile::tempdir().unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let all = [Stream::Stdout, Stream::Stderr, Stream::Metrics];
        prepare_streams(dir.path(), &all);
        // A folder where the metrics marker goes: it can be neither read nor replaced.
        std::fs::create_dir(dir.path().join("marker-metrics")).unwrap();
        let session = open_streams(dir.path(), &all, &recipient, &signer);
        assert!(!session.metrics_open(), "no sampler feeds this session");
        assert!(session.metrics_heads_held(), "the silence is visible");
        assert!(!session.heads_held(), "the log heads go on");
        assert_eq!(
            session.offer_line(Stream::Stdout, 1_000, None, b"a".to_vec()),
            Some(0)
        );
        session.stop();
    }

    #[test]
    fn a_silent_log_pump_holds_only_the_log_heads() {
        // The gates the session builds for each stream, over the same counts.
        let log_unreadable = Arc::new(AtomicU32::new(0));
        let metrics_unreadable = Arc::new(AtomicU32::new(0));
        let inner: HeightSource = Arc::new(|| Some((120, [7u8; 32])));
        let log_gate = gated_height(Arc::clone(&log_unreadable), Arc::clone(&inner));
        let metrics_gate = gated_height(Arc::clone(&metrics_unreadable), Arc::clone(&inner));

        log_unreadable.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            log_gate(),
            None,
            "the log heads are held while a pump is silent"
        );
        assert!(
            metrics_gate().is_some(),
            "a silent log pump does not hold the metrics heads"
        );
        log_unreadable.fetch_sub(1, Ordering::SeqCst);
        assert!(
            log_gate().is_some(),
            "the log heads go on once the pump reads again"
        );
    }

    #[test]
    fn a_sampler_that_cannot_read_holds_only_the_metrics_heads() {
        let log_unreadable = Arc::new(AtomicU32::new(0));
        let metrics_unreadable = Arc::new(AtomicU32::new(0));
        let inner: HeightSource = Arc::new(|| Some((120, [7u8; 32])));
        let log_gate = gated_height(Arc::clone(&log_unreadable), Arc::clone(&inner));
        let metrics_gate = gated_height(Arc::clone(&metrics_unreadable), Arc::clone(&inner));

        metrics_unreadable.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            metrics_gate(),
            None,
            "the metrics heads are held while the sampler is silent"
        );
        assert!(
            log_gate().is_some(),
            "a sampler that cannot read does not hold the log heads"
        );
        metrics_unreadable.fetch_sub(1, Ordering::SeqCst);
        assert!(
            metrics_gate().is_some(),
            "the metrics heads go on once the sampler reads again"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn metrics_resumes_at_its_own_first_position_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (recipient, _secret) = generate_keypair().unwrap();
        let signer = Arc::new(CompositeKeyPair::generate(ParamSet::Composite65).unwrap());
        let all = [Stream::Stdout, Stream::Stderr, Stream::Metrics];
        prepare_streams(dir.path(), &all);
        let session = open_streams(dir.path(), &all, &recipient, &signer);
        for _ in 0..4 {
            session.offer_numbered(Stream::Metrics, 1_000, b"m".to_vec());
        }
        session.stop();
        open_streams(dir.path(), &all, &recipient, &signer).stop();

        let session = open_streams(dir.path(), &all, &recipient, &signer);
        assert_eq!(
            session.issued(Stream::Metrics),
            4,
            "metrics goes on after its own last record"
        );
        assert_eq!(
            session.issued(Stream::Stdout),
            0,
            "the log streams did not move"
        );
        assert_eq!(
            session.issued(Stream::Stderr),
            0,
            "the log streams did not move"
        );
        session.stop();
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    #[test]
    fn heads_are_not_issued_while_a_pump_cannot_read_its_logs() {
        // SG80: the gated height returns nothing while the count is above zero, and the real height
        // again once it is back to zero.
        let unreadable = Arc::new(AtomicU32::new(0));
        let inner: HeightSource = Arc::new(|| Some((120, [7u8; 32])));
        let gated = gated_height(Arc::clone(&unreadable), inner);
        assert_eq!(gated(), Some((120, [7u8; 32])));
        unreadable.fetch_add(1, Ordering::SeqCst);
        assert_eq!(gated(), None, "held while a pump is unreadable");
        unreadable.fetch_sub(1, Ordering::SeqCst);
        assert_eq!(gated(), Some((120, [7u8; 32])));
    }
}
