//! The per-lease log session (ADR-053, ADR-068 Amendment 2): one granted store, and one writer
//! pipeline per stream. Nothing here waits on a store. `start_session` spawns, `offer` never
//! blocks, and `stop` closes the store first, so a waiting put settles at once, then joins the
//! workers on a thread of its own. A lease whose session cannot start has no logs; its deploy goes on.

use std::collections::{HashMap, HashSet};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use agent_core::observation::{Record, Stream};

use crate::granted_store::{Backoff, Expiry, GrantedStore, Putter};
use crate::observation_chain::{BatchWriter, ChainError};
use crate::observation_pipeline::{
    spawn_with_heads, HeightSource, Offer, PipelineConfig, PipelineError, PipelineSender,
    PipelineSlots, Running,
};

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
    store: Arc<GrantedStore>,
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
    let mut session = LeaseLogSession {
        store,
        running: Vec::new(),
        senders: Vec::new(),
        ended: false,
    };
    for stream_writer in writers {
        match spawn_with_heads(
            stream_writer.writer,
            stream_writer.marker,
            spec.lease_id,
            stream_writer.stream,
            spec.config,
            slots,
            Arc::clone(&spec.height),
        ) {
            Ok(running) => {
                session
                    .senders
                    .push((stream_writer.stream, running.sender.clone()));
                session.running.push(running);
            }
            Err(error) => {
                session.stop();
                return Err(SessionError::Pipeline(error));
            }
        }
    }
    Ok(Some(session))
}

impl LeaseLogSession {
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
        thread::spawn(move || {
            let (done_tx, done_rx) = mpsc::channel::<()>();
            thread::spawn(move || {
                for pipeline in running {
                    let _ = pipeline.finish();
                }
                let _ = done_tx.send(());
            });
            let _ = done_rx.recv_timeout(DRAIN_BOUND);
            store.stop();
        });
    }
}

impl Drop for LeaseLogSession {
    fn drop(&mut self) {
        self.end();
    }
}

/// One workload's slot: its session is starting, or running.
enum Slot<T> {
    Starting,
    Running(T),
}

/// The running sessions, keyed by workload, in memory. A stop ends a workload's session by its
/// workload id, so it holds even when the lease record cannot be read. A stop that arrives while
/// the session is still starting is remembered, and the session is stopped as soon as it attaches.
pub struct SessionRegistry<T> {
    inner: Mutex<RegistryState<T>>,
}

struct RegistryState<T> {
    slots: HashMap<String, Slot<T>>,
    ended_while_starting: HashSet<String>,
}

impl<T> Default for SessionRegistry<T> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(RegistryState {
                slots: HashMap::new(),
                ended_while_starting: HashSet::new(),
            }),
        }
    }
}

impl<T> SessionRegistry<T> {
    /// Claims a workload's slot before its session starts. `false` when it already has one.
    pub fn begin(&self, workload: &str) -> bool {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.slots.contains_key(workload) {
            return false;
        }
        state.ended_while_starting.remove(workload);
        state.slots.insert(workload.to_string(), Slot::Starting);
        true
    }

    /// Attaches a started session. Returns it back when the workload ended meanwhile (or never
    /// began), so the caller stops it at once.
    pub fn attach(&self, workload: &str, session: T) -> Option<T> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.ended_while_starting.remove(workload) {
            return Some(session);
        }
        match state.slots.get(workload) {
            Some(Slot::Starting) => {
                state
                    .slots
                    .insert(workload.to_string(), Slot::Running(session));
                None
            }
            _ => Some(session),
        }
    }

    /// Ends a workload. Returns its running session for the caller to stop. A session still
    /// starting is marked, and stopped when it attaches.
    pub fn end(&self, workload: &str) -> Option<T> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.slots.remove(workload) {
            Some(Slot::Running(session)) => Some(session),
            Some(Slot::Starting) => {
                state.ended_while_starting.insert(workload.to_string());
                None
            }
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn spec(enabled: bool, has_grant: bool, putter: NeverAnswers) -> SessionSpec<NeverAnswers> {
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
        assert!(registry.begin("w1"));
        assert!(!registry.begin("w1"), "one slot per workload");
        assert_eq!(registry.attach("w1", 7), None);
        assert_eq!(registry.end("w1"), Some(7));
        assert_eq!(registry.end("w1"), None, "a second stop has nothing to end");
    }

    #[test]
    fn a_stop_during_the_start_stops_the_session_when_it_attaches() {
        let registry: SessionRegistry<u32> = SessionRegistry::default();
        assert!(registry.begin("w1"));
        assert_eq!(registry.end("w1"), None);
        assert_eq!(
            registry.attach("w1", 9),
            Some(9),
            "the session that starts after the stop is handed back to be stopped"
        );
        assert!(
            registry.begin("w1"),
            "a later deploy of the same workload may begin again"
        );
    }

    #[test]
    fn an_attach_for_a_workload_that_never_began_is_handed_back() {
        let registry: SessionRegistry<u32> = SessionRegistry::default();
        assert_eq!(registry.attach("w9", 3), Some(3));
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
}
