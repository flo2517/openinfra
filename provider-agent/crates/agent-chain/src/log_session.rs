//! The per-lease log session (ADR-053, ADR-068 Amendment 2): one granted store, and one writer
//! pipeline per stream. Nothing here waits on a store. `start_session` spawns, `offer` never
//! blocks, and `stop` closes the store first, so a waiting put settles at once, then joins the
//! workers on a thread of its own. A lease whose session cannot start has no logs; its deploy goes on.

use std::sync::Arc;
use std::thread;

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

/// A running session for one lease.
pub struct LeaseLogSession {
    store: Arc<GrantedStore>,
    running: Vec<Running<Arc<GrantedStore>>>,
    senders: Vec<(Stream, PipelineSender)>,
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

    /// Ends the session without waiting: the store closes first, so a put that waits on it settles
    /// at once, then the workers are joined on a thread of their own (SG34, SG36).
    pub fn stop(self) {
        self.store.stop();
        let running = self.running;
        thread::spawn(move || {
            for pipeline in running {
                let _ = pipeline.finish();
            }
        });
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
