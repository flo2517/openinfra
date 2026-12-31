//! The production log starter (ADR-053 OW1b): turns a lease's log-grant part into a running session
//! and pumps a container's logs into it. Off until the observation switch: nothing wires it in yet.
//!
//! Every refusal that can change while the container runs is `StartError::Refused` (the observer tries
//! again); one that cannot is `StartError::Final`. Nothing here blocks the executor: the pump runs on
//! its own thread, and the session's stop drains on the observer's stop thread.

// Wired by the observation switch, after security confirms the gates.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_chain::granted_store::{Backoff, Expiry, QuorumPutter};
use agent_chain::hybridkem::PublicKey;
use agent_chain::log_grant_part::LogGrantPart;
use agent_chain::log_session::{
    start_session, LeaseLogSession, SessionError, SessionSpec, StreamWriter,
};
use agent_chain::observation_chain::{create_stream, BatchWriter};
use agent_chain::observation_pipeline::{PipelineConfig, PipelineSlots};
use agent_chain::observation_positions::{
    docker_time_now, position_after, Positions, Restart, RestartFilter,
};
use agent_core::composite::CompositeKeyPair;
use agent_core::observation::{DockerTime, LineStamp, Stream};
use agent_executor::observation_logs::{
    container_log_frames, pump_container_logs_into, LogCaptureError, LogFrame,
};
use agent_storage::client::NodeTarget;
use agent_storage::reader::ed25519_client_identity;
use bollard::Docker;
use tokio::sync::oneshot;

use crate::log_grant::{check_live, GrantRefusal, WRITE_QUORUM};
use crate::log_observer::{LogSink, SessionStarter, SignedBy, StartError};
use crate::metrics_sampler;
use agent_chain::key_change_period::period_seconds;
use agent_chain::key_change_store::Standing;

/// Bytes a pump keeps for one line before it cuts it, and the cap on one read (bounded memory).
const LINE_CAP: usize = 16 * 1024;
const BYTE_CAP: usize = 64 * 1024;
/// SG56: the most a session queues, whatever the grant says.
const DEFAULT_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// SG57: written in a lease's folder once its streams are made, so their loss is noticed.
const CREATED_MARKER: &str = "created";
/// the metrics folder has its own marker, so a lease with logs can still start metrics. Its
/// folder is made the first time, and refused only when it was made before and is gone.
const METRICS_CREATED_MARKER: &str = "created-metrics";
/// How long one node's put may take before it counts as refused.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// One storage node the directory lists: its account (the key the grant names), its current key and
/// its address.
#[derive(Clone, Debug)]
pub struct StorageNode {
    pub account: [u8; 32],
    pub key: [u8; 32],
    pub address: String,
}

/// What the starter reads from outside: the chain, the delivery of parts and the storage directory.
/// The real implementations come with the switch; tests use fakes.
pub trait LogSources: Send + Sync {
    /// This lease's log-grant part, `Ok(None)` when none has been delivered yet.
    /// The grant and the key it was checked under: the key in force, or a replaced key within its period.
    fn grant_part(&self, lease_id: u64) -> Result<Option<(LogGrantPart, [u8; 32])>, String>;

    /// Whether `signer` may still sign for this lease's consumer, read now (ADR-044 Amendment 10).
    fn standing(
        &self,
        lease_id: u64,
        signer: [u8; 32],
    ) -> Result<agent_chain::key_change_store::Standing, String>;
    /// The storage nodes listed at the finalized head, with their current keys.
    fn storage_nodes(&self) -> Result<Vec<StorageNode>, String>;
    /// The finalized height and its block hash, `None` when the chain cannot be read.
    fn finalized(&self) -> Option<(u64, [u8; 32])>;
    /// The genesis the grant is checked against (the signing genesis, as delivery uses it).
    fn genesis(&self) -> Result<[u8; 32], String>;
    /// The clock, in seconds since the Unix epoch (a grant's `not_after_unix` may only shorten).
    fn now_unix(&self) -> u64;
}

/// The starter's fixed inputs: this Agent's identity and where the stream folders live.
pub struct StarterConfig {
    pub agent: [u8; 32],
    pub ed25519_seed: [u8; 32],
    pub signer: Arc<CompositeKeyPair>,
    pub base_dir: PathBuf,
    pub pipeline: PipelineConfig,
    pub backoff: Backoff,
    /// The tenant metrics switch (off by default). With it off, no metrics stream is opened, even when
    /// the grant names one.
    pub metrics: bool,
}

pub struct LogStarter {
    sources: Arc<dyn LogSources>,
    docker: Docker,
    /// The engine the metrics sampler reads the counters through (the executor's own engine). None
    /// where no engine exists: then no sampler runs, and the logs are unaffected.
    engine: Option<Arc<dyn agent_executor::ContainerEngine>>,
    slots: Arc<PipelineSlots>,
    config: StarterConfig,
    /// SG51: the runtime the granted store's drain runs on. The observer starts on a plain thread, which
    /// has no runtime, so the start enters this one.
    runtime: tokio::runtime::Handle,
}

impl LogStarter {
    pub fn new(
        sources: Arc<dyn LogSources>,
        docker: Docker,
        engine: Option<Arc<dyn agent_executor::ContainerEngine>>,
        slots: Arc<PipelineSlots>,
        config: StarterConfig,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            sources,
            docker,
            engine,
            slots,
            config,
            runtime,
        }
    }
}

/// SG55: every grant refusal is a refusal that may change while the container runs (a renewed or corrected
/// part, a clock set right), so the observer tries again; none is final for the container.
fn refusal(error: GrantRefusal) -> StartError {
    StartError::Refused(format!("{error:?}"))
}

/// Whether the key that signed a running session's grant may still sign here (ADR-044 Amendment 10).
///
/// A failed read does not end a period sooner, and must not make it longer: the last answer holds until the
/// end of the period it gave. Without one, the session ends a whole period after the first failed read.
struct KeyWatch {
    sources: Arc<dyn LogSources>,
    lease_id: u64,
    signer: [u8; 32],
    /// When the session ends if nothing more is read: an instant, so no change of the clock moves it,
    /// and the period's last finalized block, once the key has been replaced.
    end: Mutex<Option<(Instant, Option<u64>)>>,
}

impl KeyWatch {
    fn new(sources: Arc<dyn LogSources>, lease_id: u64, signer: [u8; 32]) -> Self {
        Self {
            sources,
            lease_id,
            signer,
            end: Mutex::new(None),
        }
    }

    /// Starts the watch at the period the grant's first reading gave, so its end is known before the first
    /// periodic check: a line read after the end is not accepted, whatever the check's timing.
    fn seed(&self, end_block: u64, end_unix: u64) {
        let left = end_unix.saturating_sub(self.sources.now_unix());
        let until = Instant::now() + Duration::from_secs(left.min(period_seconds()));
        *self
            .end
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((until, Some(end_block)));
    }

    /// Whether a line may be accepted under this grant now. Cheap: no read of the chain, only the watch's own
    /// instant and the finalized head the cache holds. False once the period has passed, or the key was closed.
    fn accepting(&self) -> bool {
        let end = self
            .end
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some((until, end_block)) = *end else {
            return true;
        };
        if Instant::now() >= until {
            return false;
        }
        let head = self.sources.finalized().map(|(number, _)| number);
        !end_block.zip(head).is_some_and(|(end, head)| head >= end)
    }

    fn still_open(&self) -> bool {
        let standing = self.sources.standing(self.lease_id, self.signer);
        let mut end = self
            .end
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let after = |seconds| Instant::now() + Duration::from_secs(seconds);
        match standing {
            Ok(Standing::Current) => {
                *end = None;
                return true;
            }
            Ok(Standing::Closed) => {
                *end = Some((Instant::now(), None));
                return false;
            }
            Ok(Standing::Open {
                end_block,
                end_unix,
            }) => {
                let left = end_unix.saturating_sub(self.sources.now_unix());
                let ends = after(left.min(period_seconds()));
                *end = match *end {
                    Some((known, Some(_))) => Some((known.min(ends), Some(end_block))),
                    _ => Some((ends, Some(end_block))),
                };
            }
            Err(reason) => {
                tracing::warn!(
                    lease_id = self.lease_id,
                    %reason,
                    "the key in force cannot be read; the logs go on until the end already known"
                );
                end.get_or_insert_with(|| (after(period_seconds()), None));
            }
        }
        let Some((until, end_block)) = *end else {
            return true;
        };
        let head = self.sources.finalized().map(|(number, _)| number);
        let past = end_block.zip(head).is_some_and(|(end, head)| head >= end);
        Instant::now() < until && !past
    }
}

impl SessionStarter for LogStarter {
    fn start(
        &self,
        lease_id: u64,
        container_id: &str,
    ) -> Result<Option<Box<dyn LogSink>>, StartError> {
        let (part, consumer) = match self.sources.grant_part(lease_id) {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(None),
            Err(reason) => return Err(StartError::Refused(reason)),
        };
        // ADR-044 Amendment 10: a grant under a replaced key ends with that key's period, at the period's
        // block or its 24 hours, whichever comes first. A closed period refuses the start.
        let standing = self
            .sources
            .standing(lease_id, consumer)
            .map_err(StartError::Refused)?;
        let replaced_end = match standing {
            Standing::Current => None,
            Standing::Open { end_block, .. } => Some(end_block),
            Standing::Closed => {
                return Err(StartError::Refused(
                    "the grant's key has no open period here: it may sign nothing more".to_string(),
                ))
            }
        };
        let genesis = self.sources.genesis().map_err(StartError::Refused)?;
        let finalized = self.sources.finalized();
        let now = self.sources.now_unix();
        let expiry = check_live(
            &part,
            lease_id,
            &self.config.agent,
            consumer,
            genesis,
            finalized.map(|(height, _)| height),
            now,
        )
        .map_err(refusal)?;
        let expiry = replaced_end.map_or(expiry, |end| expiry.min(end));
        let watch = Arc::new(KeyWatch::new(Arc::clone(&self.sources), lease_id, consumer));
        if let Standing::Open {
            end_block,
            end_unix,
        } = standing
        {
            watch.seed(end_block, end_unix);
        }
        let signed_by = SignedBy {
            lease_id,
            still_open: {
                let watch = Arc::clone(&watch);
                Arc::new(move || watch.still_open())
            },
            accepting: Arc::new(move || watch.accepting()),
        };
        // SG53: the grant's streams decide which streams are written; no other stream gets a writer.
        let granted_streams = agent_storage::write::verify_grant(&part.grant)
            .map(|verified| verified.body.streams)
            .unwrap_or(0);

        let listed = self.sources.storage_nodes().map_err(StartError::Refused)?;
        let targets: Vec<NodeTarget> = part
            .nodes
            .iter()
            .filter_map(|entry| {
                listed
                    .iter()
                    .find(|node| node.account == entry.account)
                    .map(|node| NodeTarget {
                        address: node.address.clone(),
                        public_key: node.key,
                    })
            })
            .collect();
        if targets.len() < WRITE_QUORUM {
            return Err(StartError::Refused(
                "fewer than a write quorum of the grant's nodes are listed".to_string(),
            ));
        }
        let recipient = PublicKey::from_bytes(&part.recipient).map_err(|error| {
            StartError::Refused(format!("the recipient key is refused: {error}"))
        })?;
        let identity = ed25519_client_identity(&self.config.ed25519_seed)
            .map_err(|error| StartError::Final(format!("the client identity: {error}")))?;
        let node_count = targets.len();
        let putter = QuorumPutter {
            targets,
            identity,
            grant: part.grant.clone(),
            call_timeout: CALL_TIMEOUT,
        };

        let sources_height = Arc::clone(&self.sources);
        let expiry_source = Expiry {
            height: expiry,
            finalized: Arc::new(move || sources_height.finalized().map(|(height, _)| height)),
        };
        let sources_head = Arc::clone(&self.sources);
        let height_source = Arc::new(move || sources_head.finalized());
        // The grant was verified by check_live: its total byte bound is in the signed body.
        // SG56: the queue is bounded by this Agent's own limit, whatever the grant (chosen by the tenant) says.
        let granted_bytes = agent_storage::write::verify_grant(&part.grant)
            .map(|verified| usize::try_from(verified.body.max_total_bytes).unwrap_or(usize::MAX))
            .unwrap_or(usize::MAX);
        let max_bytes = granted_bytes.min(DEFAULT_QUEUE_BYTES);

        let base = self.config.base_dir.join(lease_id.to_string());
        let signer = Arc::clone(&self.config.signer);
        // Without an engine no sampler can run, and a stream nobody feeds would still have live heads.
        let metrics_on = self.config.metrics && self.engine.is_some();
        let open_writers = move |store: Arc<agent_chain::granted_store::GrantedStore>| {
            let mut writers = Vec::with_capacity(3);
            // The logs first: metrics come last, and a metrics failure never ends the logs.
            for stream in [Stream::Stdout, Stream::Stderr, Stream::Metrics] {
                if granted_streams & stream_bit(stream) == 0 {
                    continue;
                }
                if stream == Stream::Metrics && !metrics_on {
                    continue;
                }
                let dir = base.join(stream_folder(stream));
                if stream == Stream::Metrics {
                    // A metrics folder that is gone or cannot be made or recorded never refuses the logs.
                    if let Err(error) = ready_metrics_folder(&base, &dir, lease_id) {
                        tracing::warn!(%error, "tenant metrics: no metrics for this session; the logs go on");
                        continue;
                    }
                } else if !dir.join("chain.json").exists() {
                    if folder_refused(stream, base.join(CREATED_MARKER).exists(), false) {
                        // a folder made before whose state is gone would restart at zero: refused.
                        return Err(agent_chain::observation_chain::ChainError::Store(
                            "the stream folder was made before, and its state is gone: not restarted at zero"
                                .to_string(),
                        ));
                    }
                    create_stream(&dir, lease_id, stream)?;
                }
                let opened = BatchWriter::open(
                    Arc::clone(&store),
                    dir.clone(),
                    true,
                    recipient.clone(),
                    genesis,
                    Arc::clone(&signer),
                );
                let writer = match opened {
                    Ok(writer) => writer,
                    Err(error) if stream == Stream::Metrics => {
                        tracing::warn!(%error, "tenant metrics: the metrics writer did not open; the logs go on");
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                writers.push(StreamWriter {
                    stream,
                    writer,
                    marker: dir.join("shutdown.marker"),
                });
            }
            // SG57: the folder is recorded as made, so a later loss of its state is refused, not restarted.
            if !base.join(CREATED_MARKER).exists() {
                std::fs::write(base.join(CREATED_MARKER), b"")?;
            }
            Ok(writers)
        };

        let spec = SessionSpec {
            lease_id,
            enabled: true,
            has_grant: true,
            node_count,
            max_bytes,
            expiry: expiry_source,
            putter,
            backoff: self.config.backoff,
            config: self.config.pipeline,
            height: height_source,
        };
        // SG51: the store's drain is spawned on the runtime, so enter it for the start.
        let _runtime = self.runtime.enter();
        let session = match start_session(spec, &self.slots, open_writers) {
            Ok(Some(session)) => session,
            Ok(None) => return Ok(None),
            Err(SessionError::Pipeline(error)) => {
                return Err(StartError::Refused(format!("no pipeline slot: {error}")))
            }
            Err(SessionError::Writer(error)) => {
                return Err(StartError::Refused(format!(
                    "a stream cannot open: {error}"
                )))
            }
        };
        Ok(Some(Box::new(PumpedSession::start(
            session,
            self.docker.clone(),
            container_id.to_string(),
            self.engine.clone(),
            self.runtime.clone(),
            Some(signed_by),
        ))))
    }
}

/// Makes the metrics folder and its marker, or checks the ones there are. The logs' own marker says nothing about metrics: a
/// lease with logs can still start metrics. A folder made before whose state is gone is refused, not restarted at zero. A
/// marker that cannot be written takes a new folder back: without its record, a later loss would not be noticed.
fn ready_metrics_folder(
    base: &std::path::Path,
    dir: &std::path::Path,
    lease_id: u64,
) -> Result<(), String> {
    if dir.join("chain.json").exists() {
        // The Agent may have stopped between the folder and its marker: the record is made now.
        return record_metrics_folder(base);
    }
    if folder_refused(
        Stream::Metrics,
        false,
        base.join(METRICS_CREATED_MARKER).is_file(),
    ) {
        return Err("the metrics folder was made before, and its state is gone".to_string());
    }
    create_stream(dir, lease_id, Stream::Metrics).map_err(|error| error.to_string())?;
    record_metrics_folder(base).inspect_err(|_| {
        let _ = std::fs::remove_dir_all(dir);
    })
}

/// Writes the marker of the metrics folder, unless it is there.
fn record_metrics_folder(base: &std::path::Path) -> Result<(), String> {
    let marker = base.join(METRICS_CREATED_MARKER);
    if marker.is_file() {
        return Ok(());
    }
    std::fs::write(marker, b"").map_err(|error| format!("the marker was not written: {error}"))
}

/// Whether a stream whose folder is missing must be refused, because its folder was made before and
/// its state is gone. The log streams answer to the lease's marker, and metrics only to
/// its own: a lease with logs can still start metrics, and a lost metrics folder never ends the logs.
fn folder_refused(stream: Stream, lease_made_before: bool, metrics_made_before: bool) -> bool {
    match stream {
        Stream::Metrics => metrics_made_before,
        Stream::Stdout | Stream::Stderr => lease_made_before,
    }
}

/// The grant's bit for a log stream (the write grant's stream table: stdout 1, stderr 2).
fn stream_bit(stream: Stream) -> u8 {
    match stream {
        Stream::Stdout => 1,
        Stream::Stderr => 2,
        Stream::Metrics => 4,
    }
}

fn stream_folder(stream: Stream) -> &'static str {
    match stream {
        Stream::Stdout => "stdout",
        Stream::Stderr => "stderr",
        Stream::Metrics => "metrics",
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A running session with its container's log pump: the pump offers each line to the session, and
/// a stop ends the pump, then drains the session.
pub struct PumpedSession {
    /// The key of the grant: the session ends with that key's period once it is replaced.
    signed_by: Option<SignedBy>,
    session: Arc<LeaseLogSession>,
    stop: Option<oneshot::Sender<()>>,
    pump: Option<JoinHandle<()>>,
    /// The metrics sampler of this container, when the session has a metrics stream.
    sampler_stop: Option<std::sync::mpsc::Sender<()>>,
    sampler: Option<JoinHandle<()>>,
}

/// The metrics sink of a session: a sample is numbered and queued on the metrics stream, and a failed
/// read holds only the metrics heads.
struct SessionSamples(Arc<LeaseLogSession>);

impl metrics_sampler::SampleSink for SessionSamples {
    fn offer(&self, payload: Vec<u8>, at_ms: u64) -> bool {
        self.0
            .offer_numbered(Stream::Metrics, at_ms, payload)
            .is_some()
    }

    fn unreadable(&self) {
        self.0.note_metrics_unreadable();
    }

    fn readable(&self) {
        self.0.note_metrics_readable();
    }
}

impl PumpedSession {
    fn start(
        session: LeaseLogSession,
        docker: Docker,
        container: String,
        engine: Option<Arc<dyn agent_executor::ContainerEngine>>,
        runtime: tokio::runtime::Handle,
        signed_by: Option<SignedBy>,
    ) -> Self {
        let session = Arc::new(session);
        let (stop_tx, stop_rx) = oneshot::channel();
        let pump_session = Arc::clone(&session);
        let pump_container = container.clone();
        let accepting: Arc<dyn Fn() -> bool + Send + Sync> = match &signed_by {
            Some(key) => Arc::clone(&key.accepting),
            None => Arc::new(|| true),
        };
        let pump = thread::spawn(move || {
            run_pump(docker, pump_container, pump_session, stop_rx, accepting)
        });
        // The sampler starts only when the session has a metrics stream. It never ends the pump.
        let (sampler_stop, sampler) = if let (true, Some(engine)) = (session.metrics_open(), engine)
        {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let sink: Arc<dyn metrics_sampler::SampleSink> =
                Arc::new(SessionSamples(Arc::clone(&session)));
            let reads: Arc<dyn metrics_sampler::CounterReads> =
                Arc::new(metrics_sampler::EngineReads(engine));
            let handle = thread::spawn(move || {
                metrics_sampler::run_sampler(
                    &runtime,
                    reads,
                    container,
                    sink,
                    rx,
                    metrics_sampler::SAMPLE_INTERVAL,
                    now_ms,
                )
            });
            (Some(tx), Some(handle))
        } else {
            (None, None)
        };
        Self {
            signed_by,
            session,
            stop: Some(stop_tx),
            pump: Some(pump),
            sampler_stop,
            sampler,
        }
    }
}

impl LogSink for PumpedSession {
    fn signed_by(&self) -> Option<&SignedBy> {
        self.signed_by.as_ref()
    }

    fn stop(mut self: Box<Self>) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // Told together with the pump, so a slow last sample does not delay the logs' drain.
        if let Some(stop) = self.sampler_stop.take() {
            let _ = stop.send(());
        }
        if let Some(pump) = self.pump.take() {
            let _ = pump.join();
        }
        if let Some(sampler) = self.sampler.take() {
            let _ = sampler.join();
        }
        if let Ok(session) = Arc::try_unwrap(self.session) {
            session.stop();
        }
    }
}

/// The slot of a log stream in the restart filters; metrics are refused elsewhere.
fn stream_slot(stream: Stream) -> Option<usize> {
    match stream {
        Stream::Stdout => Some(0),
        Stream::Stderr => Some(1),
        Stream::Metrics => None,
    }
}

/// Runs one container's log pump on its own runtime until the container's logs end or a stop comes.
fn run_pump(
    docker: Docker,
    container: String,
    session: Arc<LeaseLogSession>,
    stop: oneshot::Receiver<()>,
    accepting: Arc<dyn Fn() -> bool + Send + Sync>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::warn!(container_id = container.as_str(), %error, "tenant logs: no runtime for the pump");
            // The pump never ran: the container's logs are not read, so its lease's heads are held (SG88).
            session.note_unreadable();
            return;
        }
    };
    runtime.block_on(async {
        let docker = &docker;
        let id = container.as_str();
        let open = move |since: i64| container_log_frames(docker, id, since);
        let running = move || async move {
            match docker.inspect_container(id, None).await {
                Ok(inspect) => match inspect.state.and_then(|state| state.running) {
                    Some(true) => Liveness::Running,
                    _ => Liveness::Stopped,
                },
                // Only "no such container" ends the pump; any other failure is a retry (SG59).
                Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => {
                    Liveness::Stopped
                }
                Err(error) => {
                    tracing::warn!(container_id = id, %error, "tenant logs: cannot read the container's state; retrying");
                    Liveness::Unknown
                }
            }
        };
        pump_container_gated(open, &container, &session, running, REOPEN_WAIT, stop, &*accepting).await;
    });
}

/// What the container's state says after a stream ends (SG59). Only `Stopped` ends the pump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Running,
    Stopped,
    Unknown,
}

/// The waits before a reopen: the first, and the cap they double up to (SG59).
#[derive(Debug, Clone, Copy)]
pub struct ReopenWait {
    pub first: Duration,
    pub max: Duration,
}

const REOPEN_WAIT: ReopenWait = ReopenWait {
    first: Duration::from_millis(500),
    max: Duration::from_secs(30),
};

/// Resolves when the stop has come, and then clears it, so it is never polled again.
async fn wait_for_stop(stop: &mut Option<oneshot::Receiver<()>>) {
    match stop {
        Some(receiver) => {
            let _ = receiver.await;
            *stop = None;
        }
        None => std::future::pending::<()>().await,
    }
}

/// How one attempt's stream ended: the logs ended, the session ended the pump, or a stop cut the
/// stream while Docker still held lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PumpEnd {
    Finished,
    Terminated,
    Cut,
}

/// The streams of a container, in the order of `Stream` slots.
const SLOTS: [Stream; 2] = [Stream::Stdout, Stream::Stderr];

/// Pumps one container's logs, and reopens the stream when it fails or ends while the container
/// still runs (SG59). The session goes on during a cut, so nothing is sealed first: the reopen
/// resumes from the last line passed on, which the pump keeps in memory, and the restart filter
/// does not offer that line again. A line is written at most once and no line is skipped. Only the
/// container's end, a stop, or a stream that never reached its last line stops the pump.
#[cfg(test)]
async fn pump_container<F, S, R, Fut>(
    open: F,
    container: &str,
    session: &LeaseLogSession,
    running: R,
    waits: ReopenWait,
    stop: oneshot::Receiver<()>,
) where
    F: FnMut(i64) -> S,
    S: tokio_stream::Stream<Item = Result<LogFrame, LogCaptureError>> + Unpin,
    R: FnMut() -> Fut,
    Fut: std::future::Future<Output = Liveness>,
{
    pump_container_gated(open, container, session, running, waits, stop, &|| true).await;
}

/// [`pump_container`] with the check each line must pass before it is accepted (see [`SignedBy::accepting`]).
async fn pump_container_gated<F, S, R, Fut>(
    mut open: F,
    container: &str,
    session: &LeaseLogSession,
    mut running: R,
    waits: ReopenWait,
    stop: oneshot::Receiver<()>,
    accepting: &(dyn Fn() -> bool + Sync),
) where
    F: FnMut(i64) -> S,
    S: tokio_stream::Stream<Item = Result<LogFrame, LogCaptureError>> + Unpin,
    R: FnMut() -> Fut,
    Fut: std::future::Future<Output = Liveness>,
{
    let mut stop = Some(stop);
    // Each stream's restart before the first attempt: where the session left the container (SG52).
    let mut first: [Option<Restart>; 2] = [None, None];
    // The last line passed on, per stream, for the reopen (SG59).
    let mut last: [Positions; 2] = [Positions::new(), Positions::new()];
    // A stream whose last line is not known is declared as a gap before its reopen.
    let mut unknown = [false; 2];
    let mut wait = waits.first;
    let mut first_attempt = true;
    let mut failing_in_a_row: u32 = 0;
    let mark = UnreadableMark::new(session);
    let mut warned_at: Option<std::time::Instant> = None;
    loop {
        // A reopen after a line without its Docker time starts from the clock now, not from the
        // session's start: lines already passed on are never offered again.
        let now = if unknown.contains(&true) {
            docker_time_now()
        } else {
            session.restart_now()
        };
        let mut restarts = [Restart::Gap, Restart::Gap];
        for index in 0..2 {
            // The last line passed on is kept across an unstamped line, so a reopen resumes after
            // it. Only a stream with no known position at all declares a gap (unknown size).
            restarts[index] = match last[index].get(container) {
                Some(at) => Restart::From(at.clone()),
                None if unknown[index] => Restart::Gap,
                None => first[index]
                    .get_or_insert_with(|| session.restart_for(SLOTS[index], container))
                    .clone(),
            };
            // A session restart's position seeds the last line too, so a cut before the next
            // line does not count the lines at that same time from zero.
            if let Restart::From(at) = &restarts[index] {
                if !last[index].contains_key(container) {
                    last[index].insert(container.to_string(), at.clone());
                }
            }
        }
        unknown = [false; 2];
        for (stream, restart) in SLOTS.iter().zip(restarts.iter()) {
            if *restart == Restart::Gap && !session.declare_gap(*stream) {
                tracing::warn!(container_id = container, "tenant logs: the restart gap was not queued; this container's logs do not resume");
                // Gave up while the container runs: the heads stay held (SG88).
                mark.hold();
                return;
            }
        }
        let since = restarts
            .iter()
            .map(|restart| RestartFilter::since(restart, now))
            .min()
            .unwrap_or(0);
        let mut filters = [
            RestartFilter::new(&restarts[0], 0, now),
            RestartFilter::new(&restarts[1], 1, now),
        ];
        let frames = open(since);
        // The session numbers the lines, across containers (SG52). Metrics are not logs and are refused.
        let name: Arc<str> = Arc::from(container);
        let mut delivered = false;
        let push =
            |stream: Stream, received_at: u64, stamp: Option<DockerTime>, payload: Vec<u8>| {
                // ADR-044 Amendment 10: a line read once the replaced key's period has passed is not accepted.
                if !accepting() {
                    return Ok(0);
                }
                let index = stream_slot(stream);
                if let (Some(index), Some(time)) = (index, stamp) {
                    let verdict = filters[index].decide(time, &payload);
                    if verdict.gap_before && !session.declare_gap(stream) {
                        return Err(agent_core::observation::ObservationError::Terminated);
                    }
                    if !verdict.offer {
                        return Ok(0);
                    }
                    let position = position_after(last[index].get(&*name), time, stream, &payload);
                    let stamp = LineStamp {
                        container: Arc::clone(&name),
                        time,
                    };
                    let number = session
                        .offer_line(stream, received_at, Some(stamp), payload)
                        .ok_or(agent_core::observation::ObservationError::Terminated)?;
                    last[index].insert(container.to_string(), position);
                    delivered = true;
                    mark.release();
                    return Ok(number);
                }
                // A line without its Docker time has no position. The last known position is kept;
                // the next reopen starts from the clock now, and declares a gap if none is known.
                if let Some(index) = index {
                    unknown[index] = true;
                }
                session
                    .offer_line(stream, received_at, None, payload)
                    .ok_or(agent_core::observation::ObservationError::Terminated)
            };
        // An attempt that stays open UNREADABLE_RELEASE_AFTER without error releases the mark (SG87).
        let (result, attempt_elapsed) = {
            let started = std::time::Instant::now();
            let attempt = pump_lines(frames, push, &mut stop);
            tokio::pin!(attempt);
            let mut timer_armed = true;
            let result = loop {
                tokio::select! {
                    done = &mut attempt => break done,
                    _ = tokio::time::sleep(UNREADABLE_RELEASE_AFTER), if timer_armed => {
                        timer_armed = false;
                        mark.release();
                    }
                }
            };
            (result, started.elapsed())
        };
        // The session ended the pump (the lease went terminal): nothing more is offered (SG59).
        if matches!(result, Ok(PumpEnd::Terminated)) {
            // The session refused a line while the container runs: the logs are not kept, so the heads
            // stay held (SG88). A stopped session changes nothing.
            mark.hold();
            return;
        }
        // Attempts that fail in a row hold the mark and warn (SG80). An attempt that ends with no line in
        // under UNREADABLE_RELEASE_AFTER counts as a failure too: a stream that answers empty proves
        // nothing (SG89). Failures declare no gap (SG66).
        if delivered {
            failing_in_a_row = 0;
        } else if result.is_err() || attempt_elapsed < UNREADABLE_RELEASE_AFTER {
            failing_in_a_row += 1;
        }
        if failing_in_a_row >= UNREADABLE_AFTER {
            mark.hold();
            if warned_at.is_none_or(|at| at.elapsed() >= UNREADABLE_WARN_EVERY) {
                tracing::warn!(
                    container_id = container,
                    failing_in_a_row,
                    "tenant logs: the container's logs cannot be read; no signed head is issued for this lease until they are read again"
                );
                warned_at = Some(std::time::Instant::now());
            }
        }
        // A position never reached at a clean end of the logs is declared as a gap (SG52). After a
        // failed attempt nothing is declared: the next attempt goes on from the same position (SG66).
        if result.is_ok() {
            for (stream, filter) in SLOTS.iter().zip(filters.iter_mut()) {
                if filter.finish() {
                    session.declare_gap(*stream);
                }
            }
        }
        if stop.is_none() {
            // The stop came during the attempt: the lines read so far are in the session. A stream
            // cut at the end of the stop grace still had lines Docker holds: a gap on each stream (SG59).
            if matches!(result, Ok(PumpEnd::Cut)) {
                for stream in SLOTS {
                    session.declare_gap(stream);
                }
            }
            mark.release();
            return;
        }
        match result.map(|_| ()) {
            Ok(()) => {
                // The stream ended. It is reopened unless the container has stopped (SG59).
                if running().await == Liveness::Stopped {
                    mark.release();
                    return;
                }
                tracing::warn!(
                    container_id = container,
                    "tenant logs: the stream ended while the container runs; reopening"
                );
            }
            Err(error) => {
                tracing::warn!(container_id = container, %error, "tenant logs: the stream failed; reopening from the last line passed on");
            }
        }
        if !first_attempt && delivered {
            wait = waits.first;
        }
        first_attempt = false;
        let stopped = tokio::select! {
            _ = tokio::time::sleep(wait) => false,
            _ = wait_for_stop(&mut stop) => true,
        };
        if stopped {
            // The lines Docker still holds after the last one passed on are not read. Say so to the
            // tenant as a gap on each stream, not only in the provider's log (SG59).
            tracing::warn!(container_id = container, "tenant logs: stopped while waiting to reopen; the lines after the last one read are not read");
            for stream in SLOTS {
                session.declare_gap(stream);
            }
            mark.release();
            return;
        }
        wait = (wait * 2).min(waits.max);
    }
}

/// Attempts in a row that read no line, after which a container's logs count as unreadable: the
/// lease's heads are held and the warning starts (SG80). No gap is declared for a failure (SG66).
const UNREADABLE_AFTER: u32 = 3;

/// An attempt open this long without an error shows the container's logs can be read (SG87).
const UNREADABLE_RELEASE_AFTER: Duration = Duration::from_secs(5);

/// How often the warning repeats while the logs stay unreadable (SG80).
const UNREADABLE_WARN_EVERY: Duration = Duration::from_secs(600);

/// The session's unreadable mark for one pump. It is released only by a line read, by an attempt
/// open for `UNREADABLE_RELEASE_AFTER` without error, or by a stop or a stopped container (SG87, SG88).
/// Every other way out of the pump keeps it held until the session ends: a pump that gives up while
/// the container runs must not leave its lease looking alive.
struct UnreadableMark<'a> {
    session: &'a LeaseLogSession,
    held: std::cell::Cell<bool>,
}

impl<'a> UnreadableMark<'a> {
    fn new(session: &'a LeaseLogSession) -> Self {
        Self {
            session,
            held: std::cell::Cell::new(false),
        }
    }

    fn hold(&self) {
        if !self.held.get() {
            self.session.note_unreadable();
            self.held.set(true);
        }
    }

    fn release(&self) {
        if self.held.get() {
            self.session.note_readable();
            self.held.set(false);
        }
    }
}

/// How long a stop waits for the lines Docker still holds (SG54). A container that has exited ends its
/// log stream by itself; a running one is cut after this.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// Pumps frames into `push` until the stream ends. A stop does not cut the stream at once: the lines
/// still held, and a last line without a newline, are read first, for up to `STOP_GRACE` (SG54).
async fn pump_lines<S, F>(
    frames: S,
    push: F,
    stop: &mut Option<oneshot::Receiver<()>>,
) -> Result<PumpEnd, LogCaptureError>
where
    S: tokio_stream::Stream<Item = Result<LogFrame, LogCaptureError>> + Unpin,
    F: FnMut(
        Stream,
        u64,
        Option<DockerTime>,
        Vec<u8>,
    ) -> Result<u64, agent_core::observation::ObservationError>,
{
    let pump = pump_container_logs_into(push, BYTE_CAP, frames, LINE_CAP, now_ms);
    tokio::pin!(pump);
    tokio::select! {
        result = &mut pump => result.map(|summary| if summary.stopped_by_termination { PumpEnd::Terminated } else { PumpEnd::Finished }),
        _ = wait_for_stop(stop) => match tokio::time::timeout(STOP_GRACE, &mut pump).await {
            Ok(result) => result.map(|summary| if summary.stopped_by_termination { PumpEnd::Terminated } else { PumpEnd::Finished }),
            Err(_) => {
                tracing::warn!("tenant logs: the stop cut a log stream that was still running");
                Ok(PumpEnd::Cut)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_grant::tests::{accepted_part, agent, EXPIRY, LEASE, NOW};
    use std::sync::Mutex;

    #[test]
    fn the_metrics_folder_is_taken_back_when_its_marker_cannot_be_written() {
        let base = tempfile::tempdir().expect("a base folder");
        let dir = base.path().join(stream_folder(Stream::Metrics));
        // The marker's name is taken by a folder, so writing the marker fails after the folder is made.
        std::fs::create_dir(base.path().join(METRICS_CREATED_MARKER)).expect("a blocking folder");
        assert!(ready_metrics_folder(base.path(), &dir, LEASE).is_err());
        assert!(
            !dir.exists(),
            "the metrics folder is kept without its marker: a later loss would not be noticed"
        );
    }

    #[test]
    fn the_metrics_folder_and_its_marker_are_made_together() {
        let base = tempfile::tempdir().expect("a base folder");
        let dir = base.path().join(stream_folder(Stream::Metrics));
        ready_metrics_folder(base.path(), &dir, LEASE).expect("the folder and its marker");
        assert!(dir.exists());
        assert!(base.path().join(METRICS_CREATED_MARKER).exists());
    }

    /// The Agent stopped after the folder and before its marker: the next session makes the record.
    #[test]
    fn a_metrics_folder_without_its_marker_is_recorded_at_the_next_session() {
        let base = tempfile::tempdir().expect("a base folder");
        let dir = base.path().join(stream_folder(Stream::Metrics));
        create_stream(&dir, LEASE, Stream::Metrics).expect("the folder");
        ready_metrics_folder(base.path(), &dir, LEASE).expect("the record is made");
        assert!(base.path().join(METRICS_CREATED_MARKER).is_file());
        std::fs::remove_dir_all(&dir).expect("the folder is lost");
        assert!(ready_metrics_folder(base.path(), &dir, LEASE).is_err());
        assert!(!dir.exists(), "a lost folder is not restarted at zero");
    }

    #[test]
    fn a_lease_with_logs_can_start_metrics_and_a_lost_folder_refuses_only_its_own_stream() {
        // the lease's marker refuses the log streams only.
        assert!(folder_refused(Stream::Stdout, true, false));
        assert!(folder_refused(Stream::Stderr, true, false));
        assert!(
            !folder_refused(Stream::Metrics, true, false),
            "a lease with logs starts metrics: its folder was never made"
        );
        // A metrics folder made before, now gone, refuses metrics and nothing else.
        assert!(folder_refused(Stream::Metrics, true, true));
        assert!(!folder_refused(Stream::Stdout, false, true));
        assert!(
            !folder_refused(Stream::Stdout, false, false),
            "a new lease makes its folders"
        );
    }

    /// Fake sources: the answers are set per test.
    struct FakeSources {
        part: Mutex<Option<LogGrantPart>>,
        finalized: Option<(u64, [u8; 32])>,
        now: u64,
        nodes: Vec<StorageNode>,
    }

    impl LogSources for FakeSources {
        fn grant_part(&self, _lease_id: u64) -> Result<Option<(LogGrantPart, [u8; 32])>, String> {
            Ok(self
                .part
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .map(|part| (part, crate::log_grant::tests::consumer())))
        }
        fn storage_nodes(&self) -> Result<Vec<StorageNode>, String> {
            Ok(self.nodes.clone())
        }
        fn standing(&self, _lease_id: u64, _signer: [u8; 32]) -> Result<Standing, String> {
            Ok(Standing::Current)
        }
        fn finalized(&self) -> Option<(u64, [u8; 32])> {
            self.finalized
        }
        fn genesis(&self) -> Result<[u8; 32], String> {
            Ok([9; 32])
        }
        fn now_unix(&self) -> u64 {
            self.now
        }
    }

    fn starter(finalized: Option<(u64, [u8; 32])>, part: Option<LogGrantPart>) -> LogStarter {
        starter_with_nodes(finalized, part, Vec::new())
    }

    fn starter_with_nodes(
        finalized: Option<(u64, [u8; 32])>,
        part: Option<LogGrantPart>,
        nodes: Vec<StorageNode>,
    ) -> LogStarter {
        let sources = Arc::new(FakeSources {
            part: Mutex::new(part),
            finalized,
            now: NOW,
            nodes,
        });
        LogStarter::new(
            sources,
            Docker::connect_with_local_defaults().expect("a client without a daemon"),
            None,
            Arc::new(PipelineSlots::new(4)),
            StarterConfig {
                agent: agent(),
                ed25519_seed: [1; 32],
                signer: Arc::new(
                    CompositeKeyPair::from_seed(
                        agent_core::composite::ParamSet::Composite65,
                        &[2; 64],
                    )
                    .expect("a key"),
                ),
                base_dir: std::env::temp_dir().join("log-starter-test"),
                pipeline: PipelineConfig {
                    queue_capacity: 8,
                    batch_records: 4,
                    flush_interval: Duration::from_millis(50),
                },
                backoff: Backoff {
                    min: Duration::from_millis(10),
                    max: Duration::from_millis(100),
                },
                metrics: false,
            },
            RUNTIME.get_or_init(runtime_for_tests).handle().clone(),
        )
    }

    /// One runtime for the tests, kept alive as the drain's runtime would be in the Agent.
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();

    fn runtime_for_tests() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a test runtime")
    }

    #[test]
    fn no_delivered_part_means_logs_off_without_a_refusal() {
        let starter = starter(Some((1, [0; 32])), None);
        assert!(matches!(starter.start(LEASE, "c1"), Ok(None)));
    }

    #[test]
    fn an_unreadable_finalized_height_is_refused_so_it_is_tried_again() {
        let starter = starter(None, Some(accepted_part()));
        assert!(matches!(
            starter.start(LEASE, "c1"),
            Err(StartError::Refused(_))
        ));
    }

    #[test]
    fn a_grant_at_or_past_its_expiry_height_is_refused_so_it_is_tried_again() {
        let starter = starter(Some((EXPIRY, [0; 32])), Some(accepted_part()));
        assert!(matches!(
            starter.start(LEASE, "c1"),
            Err(StartError::Refused(_))
        ));
    }

    #[test]
    fn a_grant_for_another_lease_is_refused_so_it_is_tried_again() {
        let starter = starter(Some((1, [0; 32])), Some(accepted_part()));
        assert!(matches!(
            starter.start(LEASE + 1, "c1"),
            Err(StartError::Refused(_))
        ));
    }

    #[test]
    fn a_grant_with_no_listed_quorum_is_refused_so_it_is_tried_again() {
        // The accepted grant names three nodes, and the fake lists none of them.
        let starter = starter(Some((1, [0; 32])), Some(accepted_part()));
        let outcome = starter.start(LEASE, "c1");
        assert!(
            matches!(outcome, Err(StartError::Refused(_))),
            "got {:?}",
            outcome.as_ref().err()
        );
    }

    /// SG51: the observer starts on a plain thread. A session must start there, not panic for want of a
    /// runtime, and the started session must be stoppable.
    #[test]
    fn a_session_starts_from_a_plain_thread() {
        let (recipient, _) = agent_chain::hybridkem::generate_keypair().expect("a recipient key");
        let mut part = accepted_part();
        part.recipient = recipient.to_bytes();
        let nodes = part
            .nodes
            .iter()
            .map(|entry| StorageNode {
                account: entry.account,
                key: [7; 32],
                address: "127.0.0.1:9".to_string(),
            })
            .collect();
        let base = std::env::temp_dir().join(format!("log-starter-sg51-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut starter = starter_with_nodes(Some((1, [0; 32])), Some(part), nodes);
        starter.config.base_dir = base.clone();
        let starter = Arc::new(starter);
        let outcome = thread::spawn(move || starter.start(LEASE, "c1"))
            .join()
            .expect("the start must not panic on a plain thread");
        let sink = match outcome {
            Ok(Some(sink)) => sink,
            other => panic!("expected a session, got {:?}", other.map(|s| s.is_some())),
        };
        sink.stop();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// SG54: a stop does not drop the lines the stream still holds. Here the last line arrives after the
    /// stop, and the stream ends by itself: the line is offered, where a stop that cut the pump at once
    /// would lose it.
    #[tokio::test]
    async fn the_lines_still_held_at_a_stop_are_offered() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<LogFrame, LogCaptureError>>(8);
        let frames = tokio_stream::wrappers::ReceiverStream::new(rx);
        let offered = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&offered);
        let push =
            move |_stream: Stream, _at: u64, _stamp: Option<DockerTime>, payload: Vec<u8>| {
                let mut lines = sink.lock().unwrap_or_else(|p| p.into_inner());
                lines.push(String::from_utf8_lossy(&payload).into_owned());
                Ok(lines.len() as u64 - 1)
            };
        tx.send(Ok(LogFrame {
            stream: Stream::Stdout,
            bytes: b"first\n".to_vec(),
        }))
        .await
        .expect("send");
        let (stop_tx, stop_rx) = oneshot::channel();
        let _ = stop_tx.send(());
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx
                .send(Ok(LogFrame {
                    stream: Stream::Stderr,
                    bytes: b"last without a newline".to_vec(),
                }))
                .await;
            // Dropping tx ends the stream, as a container that has exited does.
        });
        let _ = pump_lines(frames, push, &mut Some(stop_rx)).await;
        writer.await.expect("writer");
        let lines = offered.lock().unwrap_or_else(|p| p.into_inner()).clone();
        assert!(lines.iter().any(|t| t.contains("first")), "{lines:?}");
        assert!(
            lines.iter().any(|t| t.contains("last without a newline")),
            "the line held at the stop is offered: {lines:?}"
        );
    }

    /// SG53: a grant whose tenant is not the lease's consumer is refused, and tried again.
    #[test]
    fn a_grant_from_another_tenant_is_refused_so_it_is_tried_again() {
        struct OtherConsumer;
        impl LogSources for OtherConsumer {
            fn grant_part(&self, _: u64) -> Result<Option<(LogGrantPart, [u8; 32])>, String> {
                Ok(Some((accepted_part(), [0xEE; 32])))
            }
            fn standing(&self, _: u64, _: [u8; 32]) -> Result<Standing, String> {
                Ok(Standing::Current)
            }
            fn storage_nodes(&self) -> Result<Vec<StorageNode>, String> {
                Ok(Vec::new())
            }
            fn finalized(&self) -> Option<(u64, [u8; 32])> {
                Some((1, [0; 32]))
            }
            fn genesis(&self) -> Result<[u8; 32], String> {
                Ok([9; 32])
            }
            fn now_unix(&self) -> u64 {
                NOW
            }
        }
        let mut starter = starter(None, None);
        starter.sources = Arc::new(OtherConsumer);
        assert!(matches!(
            starter.start(LEASE, "c1"),
            Err(StartError::Refused(_))
        ));
    }

    /// ADR-044 Amendment 10: a grant under a replaced key whose period has closed starts nothing and is tried
    /// again, so a grant of the key in force can reopen the logs.
    #[test]
    fn a_grant_under_a_closed_key_period_is_refused_so_it_is_tried_again() {
        struct ClosedKey;
        impl LogSources for ClosedKey {
            fn grant_part(&self, _: u64) -> Result<Option<(LogGrantPart, [u8; 32])>, String> {
                Ok(Some((accepted_part(), crate::log_grant::tests::consumer())))
            }
            fn standing(&self, _: u64, _: [u8; 32]) -> Result<Standing, String> {
                Ok(Standing::Closed)
            }
            fn storage_nodes(&self) -> Result<Vec<StorageNode>, String> {
                Ok(Vec::new())
            }
            fn finalized(&self) -> Option<(u64, [u8; 32])> {
                Some((1, [0; 32]))
            }
            fn genesis(&self) -> Result<[u8; 32], String> {
                Ok([9; 32])
            }
            fn now_unix(&self) -> u64 {
                NOW
            }
        }
        let mut starter = starter(None, None);
        starter.sources = Arc::new(ClosedKey);
        assert!(matches!(
            starter.start(LEASE, "c1"),
            Err(StartError::Refused(reason)) if reason.contains("no open period")
        ));
    }

    /// ADR-044 Amendment 10: a line is not accepted once the replaced key's period has passed, without waiting for
    /// the periodic check; a period still open accepts.
    #[test]
    fn a_replaced_key_accepts_no_line_once_its_period_has_passed() {
        struct Clock;
        impl LogSources for Clock {
            fn grant_part(&self, _: u64) -> Result<Option<(LogGrantPart, [u8; 32])>, String> {
                Ok(None)
            }
            fn standing(&self, _: u64, _: [u8; 32]) -> Result<Standing, String> {
                Ok(Standing::Current)
            }
            fn storage_nodes(&self) -> Result<Vec<StorageNode>, String> {
                Ok(Vec::new())
            }
            fn finalized(&self) -> Option<(u64, [u8; 32])> {
                Some((1, [0; 32]))
            }
            fn genesis(&self) -> Result<[u8; 32], String> {
                Ok([9; 32])
            }
            fn now_unix(&self) -> u64 {
                NOW
            }
        }
        let watch = KeyWatch::new(Arc::new(Clock), LEASE, [1; 32]);
        assert!(
            watch.accepting(),
            "no period has been read: nothing has ended"
        );
        watch.seed(100, NOW + 3600);
        assert!(watch.accepting(), "an open period accepts");
        watch.seed(100, NOW);
        assert!(
            !watch.accepting(),
            "a period that has ended accepts nothing"
        );
    }

    /// ADR-044 Amendment 10: the key of a running session is watched from its start, so a change made while
    /// it runs ends it with the period; a failed read ends it neither sooner nor later.
    #[test]
    fn a_running_session_ends_with_its_key_s_period_and_not_on_a_failed_read() {
        type Answer = Result<Standing, String>;
        struct Script(Mutex<Answer>, Mutex<Option<u64>>);
        impl LogSources for Script {
            fn grant_part(&self, _: u64) -> Result<Option<(LogGrantPart, [u8; 32])>, String> {
                Ok(None)
            }
            fn standing(&self, _: u64, _: [u8; 32]) -> Answer {
                self.0.lock().unwrap().clone()
            }
            fn storage_nodes(&self) -> Result<Vec<StorageNode>, String> {
                Ok(Vec::new())
            }
            fn finalized(&self) -> Option<(u64, [u8; 32])> {
                self.1.lock().unwrap().map(|number| (number, [0; 32]))
            }
            fn genesis(&self) -> Result<[u8; 32], String> {
                Ok([9; 32])
            }
            fn now_unix(&self) -> u64 {
                NOW
            }
        }
        let script = Arc::new(Script(Mutex::new(Ok(Standing::Current)), Mutex::new(None)));
        let watch = |standing: Answer| {
            *script.0.lock().unwrap() = standing;
            KeyWatch::new(script.clone(), LEASE, [1; 32])
        };
        let open = |end_unix| {
            Ok(Standing::Open {
                end_block: 100,
                end_unix,
            })
        };
        let failed = || Err("the chain cannot be read".to_string());

        // In force, then unreadable, then replaced, then unreadable again: it goes on.
        let running = watch(Ok(Standing::Current));
        for standing in [Ok(Standing::Current), failed(), open(NOW + 3600), failed()] {
            *script.0.lock().unwrap() = standing;
            assert!(running.still_open());
        }
        // The period's last block, seen while the key cannot be read.
        *script.1.lock().unwrap() = Some(99);
        assert!(running.still_open());
        *script.1.lock().unwrap() = Some(100);
        assert!(!running.still_open());
        *script.1.lock().unwrap() = None;
        // Its last second, with no read at all; and a closed period.
        let ending = watch(open(NOW + 1));
        assert!(ending.still_open());
        *script.0.lock().unwrap() = failed();
        std::thread::sleep(Duration::from_millis(1100));
        assert!(!ending.still_open());
        assert!(!watch(Ok(Standing::Closed)).still_open());
    }

    /// A real session with a store that accepts every object, for the pump's reopen tests (SG59).
    struct Accepts;

    #[async_trait::async_trait]
    impl agent_chain::granted_store::Putter for Accepts {
        async fn put_object(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<(), agent_storage::client::GrantedRefusal> {
            Ok(())
        }
    }

    const PUMP_GENESIS: [u8; 32] = [0x33; 32];

    fn pump_session(dir: &std::path::Path) -> LeaseLogSession {
        pump_session_with(dir, Accepts)
    }

    fn pump_session_with<P: agent_chain::granted_store::Putter + 'static>(
        dir: &std::path::Path,
        putter: P,
    ) -> LeaseLogSession {
        let signer = Arc::new(
            CompositeKeyPair::generate(agent_core::composite::ParamSet::Composite65).unwrap(),
        );
        pump_session_signed(dir, putter, signer)
    }

    /// The same session, signing its batches with `signer`.
    fn pump_session_signed<P: agent_chain::granted_store::Putter + 'static>(
        dir: &std::path::Path,
        putter: P,
        signer: Arc<CompositeKeyPair>,
    ) -> LeaseLogSession {
        use agent_chain::granted_store::{Backoff, Expiry};
        use agent_chain::log_session::{start_session, SessionSpec, StreamWriter};
        use agent_chain::observation_chain::BatchWriter;
        use agent_chain::observation_pipeline::PipelineSlots;
        let (recipient, _secret) = agent_chain::hybridkem::generate_keypair().unwrap();
        let slots = PipelineSlots::new(4);
        for (stream, name) in [(Stream::Stdout, "stdout"), (Stream::Stderr, "stderr")] {
            agent_chain::observation_chain::create_stream(&dir.join(name), 42, stream).unwrap();
        }
        let spec = SessionSpec {
            lease_id: 42,
            enabled: true,
            has_grant: true,
            node_count: 3,
            max_bytes: 1 << 20,
            expiry: Expiry {
                height: 1_000,
                finalized: Arc::new(|| Some(10)),
            },
            putter,
            backoff: Backoff {
                min: Duration::from_millis(1),
                max: Duration::from_millis(5),
            },
            config: PipelineConfig {
                queue_capacity: 64,
                batch_records: 2,
                flush_interval: Duration::from_millis(5),
            },
            height: Arc::new(|| None),
        };
        start_session(spec, &slots, |store| {
            let mut writers = Vec::new();
            for (stream, name) in [(Stream::Stdout, "stdout"), (Stream::Stderr, "stderr")] {
                let folder = dir.join(name);
                let writer = BatchWriter::open(
                    store.clone(),
                    folder.clone(),
                    true,
                    recipient.clone(),
                    PUMP_GENESIS,
                    Arc::clone(&signer),
                )?;
                writers.push(StreamWriter {
                    stream,
                    writer,
                    marker: folder.join("marker"),
                });
            }
            Ok(writers)
        })
        .unwrap()
        .expect("a session")
    }

    /// One stamped line of container c1, at `second` of 2030.
    fn line(second: i64) -> Result<LogFrame, LogCaptureError> {
        Ok(LogFrame {
            stream: Stream::Stdout,
            bytes: format!("2030-01-01T00:00:{second:02}.000000000Z line {second}\n").into_bytes(),
        })
    }

    /// The Docker time of `second` of 2030 as epoch seconds, as `since` is given.
    fn at(second: i64) -> i64 {
        1_893_456_000 + second
    }

    /// A fake Docker that keeps its lines and serves them from `since` on, as Docker does.
    fn docker_lines(lines: &[i64], since: i64) -> Vec<Result<LogFrame, LogCaptureError>> {
        lines
            .iter()
            .filter(|s| at(**s) >= since)
            .map(|s| line(*s))
            .collect()
    }

    const TINY: ReopenWait = ReopenWait {
        first: Duration::from_millis(1),
        max: Duration::from_millis(2),
    };

    /// A cut stream reopens from the last line passed on: six lines give six numbers, none twice.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cut_stream_loses_no_line_and_repeats_none() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=6).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            let mut frames = docker_lines(&lines, since);
            if attempts == 1 {
                frames.truncate(3);
                frames.push(Err(LogCaptureError::Source(
                    "the connection was cut".into(),
                )));
            }
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        assert_eq!(attempts, 2, "the pump reopened once");
        assert_eq!(
            session.issued(Stream::Stdout),
            6,
            "each of the six lines takes one number, none twice"
        );
    }

    /// A stream that ends while the container still runs is reopened (SG59).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stream_that_ends_while_the_container_runs_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=6).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            let mut frames = docker_lines(&lines, since);
            if attempts == 1 {
                frames.truncate(3);
            }
            tokio_stream::iter(frames)
        };
        // Running at the first clean end, stopped at the second.
        let calls = std::cell::Cell::new(0);
        let running = || {
            let call = calls.get();
            calls.set(call + 1);
            async move {
                if call == 0 {
                    Liveness::Running
                } else {
                    Liveness::Stopped
                }
            }
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(open, "c1", &session, running, TINY, stop).await;
        assert_eq!(attempts, 2, "the pump reopened after the clean end");
        assert_eq!(session.issued(Stream::Stdout), 6);
    }

    /// A stream that ends when the container has stopped ends the pump, with no reopen (SG59).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_container_ends_the_pump() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=3).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            tokio_stream::iter(docker_lines(&lines, since))
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        assert_eq!(attempts, 1, "no reopen once the container has stopped");
        assert_eq!(session.issued(Stream::Stdout), 3);
    }

    /// A line without its Docker time does not make the reopen replay the lines already passed on:
    /// the reopen resumes after the last stamped line.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unstamped_line_does_not_replay_passed_lines() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=3).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            let mut frames = docker_lines(&lines, since);
            if attempts == 1 {
                frames.truncate(2);
                frames.insert(
                    2,
                    Ok(LogFrame {
                        stream: Stream::Stdout,
                        bytes: b"no stamp here\n".to_vec(),
                    }),
                );
                frames.push(Err(LogCaptureError::Source("cut".into())));
            }
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        assert_eq!(attempts, 2, "one reopen after the cut");
        assert_eq!(
            session.issued(Stream::Stdout),
            4,
            "two lines, the unstamped line once, then line three: no line twice"
        );
    }

    /// A stop that cuts a stream still running at the end of the grace declares a gap on each
    /// stream, as a stop during the wait does (SG59).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_that_cuts_a_running_stream_declares_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let open = |_since: i64| tokio_stream::pending::<Result<LogFrame, LogCaptureError>>();
        let (stop_tx, stop) = oneshot::channel();
        let _ = stop_tx.send(());
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Running },
            TINY,
            stop,
        )
        .await;
        assert_eq!(session.issued(Stream::Stdout), 1, "a gap on stdout");
        assert_eq!(session.issued(Stream::Stderr), 1, "a gap on stderr");
    }

    /// Keeps every object the granted store puts, by name.
    #[derive(Default)]
    struct Capture(Mutex<Vec<(String, Vec<u8>)>>);

    #[async_trait::async_trait]
    impl agent_chain::granted_store::Putter for Capture {
        async fn put_object(
            &self,
            name: &str,
            bytes: &[u8],
        ) -> Result<(), agent_storage::client::GrantedRefusal> {
            self.0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((name.to_string(), bytes.to_vec()));
            Ok(())
        }
    }

    /// A line from a container comes out as a batch that verifies under the composite key the session
    /// signs with, and under no other key (ADR-053 §2; the real container is suite 107).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_batch_verifies_under_the_session_key_only() {
        use agent_chain::observation_chain::decode_sealed;
        use agent_chain::observation_seal::check_sealed;
        let dir = tempfile::tempdir().unwrap();
        let signer = Arc::new(
            CompositeKeyPair::generate(agent_core::composite::ParamSet::Composite65).unwrap(),
        );
        let other =
            CompositeKeyPair::generate(agent_core::composite::ParamSet::Composite65).unwrap();
        let capture = Arc::new(Capture::default());
        let session = pump_session_signed(dir.path(), Arc::clone(&capture), Arc::clone(&signer));
        let lines: Vec<i64> = (1..=4).collect();
        let open = |since: i64| tokio_stream::iter(docker_lines(&lines, since));
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        // The batches are written by the store's drain: wait for the sealed objects.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let sealed = loop {
            let found: Vec<Vec<u8>> = capture
                .0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|(name, _)| name.ends_with(".sealed"))
                .map(|(_, bytes)| bytes.clone())
                .collect();
            if !found.is_empty() || std::time::Instant::now() > deadline {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert!(!sealed.is_empty(), "a sealed batch was stored");
        for bytes in &sealed {
            let batch = decode_sealed(bytes).expect("a sealed batch decodes");
            assert!(
                check_sealed(&signer.public_key(), &batch).is_ok(),
                "the batch verifies under the session's key"
            );
            assert!(
                check_sealed(&other.public_key(), &batch).is_err(),
                "it fails under another key"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn three_failures_hold_the_heads_until_a_line_is_read() {
        // SG80: the third failure in a row holds the lease's heads; the next line read releases them.
        // The failures declare no gap (SG66).
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=2).collect();
        let mut attempts = 0;
        let held_before_the_line = std::cell::Cell::new(false);
        let open = |since: i64| {
            attempts += 1;
            if attempts <= 3 {
                return tokio_stream::iter(vec![Err(LogCaptureError::Source(
                    "docker down".into(),
                ))]);
            }
            // The fourth attempt is opened after three failures: the heads are held now.
            held_before_the_line.set(session.heads_held());
            tokio_stream::iter(docker_lines(&lines, since))
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        assert!(held_before_the_line.get(), "three failures hold the heads");
        assert!(!session.heads_held(), "a line read releases them");
        assert_eq!(
            session.issued(Stream::Stdout),
            2,
            "the two lines and no gap for the failures"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_line_from_a_stream_that_stays_open_releases_the_heads() {
        // SG87: the streams are followed, so an attempt lasts as long as the container. The first line
        // read releases the heads while the stream is still open.
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let mut attempts = 0;
        let open = |since: i64| -> std::pin::Pin<
            Box<dyn tokio_stream::Stream<Item = Result<LogFrame, LogCaptureError>> + Send>,
        > {
            attempts += 1;
            if attempts <= 3 {
                Box::pin(tokio_stream::iter(vec![Err::<LogFrame, LogCaptureError>(
                    LogCaptureError::Source("docker down".into()),
                )]))
            } else {
                use tokio_stream::StreamExt;
                Box::pin(
                    tokio_stream::iter(docker_lines(&[1], since)).chain(tokio_stream::pending()),
                )
            }
        };
        let (stop_tx, stop) = oneshot::channel();
        let pump = pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Running },
            TINY,
            stop,
        );
        tokio::pin!(pump);
        tokio::select! {
            _ = &mut pump => panic!("the pump must not end while the stream stays open"),
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
        assert_eq!(session.issued(Stream::Stdout), 1, "the line was read");
        assert!(
            !session.heads_held(),
            "a line read releases the heads while the stream is open"
        );
        let _ = stop_tx.send(());
        pump.await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_stream_open_for_the_release_time_releases_the_heads() {
        // SG87: an open stream with no line and no error shows the container's logs can be read.
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let mut attempts = 0;
        let open = |_since: i64| -> std::pin::Pin<
            Box<dyn tokio_stream::Stream<Item = Result<LogFrame, LogCaptureError>> + Send>,
        > {
            attempts += 1;
            if attempts <= 3 {
                Box::pin(tokio_stream::iter(vec![Err::<LogFrame, LogCaptureError>(
                    LogCaptureError::Source("docker down".into()),
                )]))
            } else {
                use tokio_stream::StreamExt;
                Box::pin(
                    tokio_stream::pending::<Result<LogFrame, LogCaptureError>>()
                        .chain(tokio_stream::pending()),
                )
            }
        };
        let (stop_tx, stop) = oneshot::channel();
        let pump = pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Running },
            TINY,
            stop,
        );
        tokio::pin!(pump);
        tokio::select! {
            _ = &mut pump => panic!("the pump must not end while the stream stays open"),
            _ = tokio::time::sleep(UNREADABLE_RELEASE_AFTER + Duration::from_millis(500)) => {}
        }
        assert!(
            !session.heads_held(),
            "an open stream with no error releases the heads"
        );
        let _ = stop_tx.send(());
        pump.await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn empty_attempts_count_as_failures_and_hold_the_heads() {
        // SG89: a stream that answers empty proves nothing. Three such attempts hold the heads.
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let attempts = std::cell::Cell::new(0u32);
        let held_at_fourth = std::cell::Cell::new(false);
        let open = |_since: i64| {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 4 {
                held_at_fourth.set(session.heads_held());
            }
            tokio_stream::iter(Vec::<Result<LogFrame, LogCaptureError>>::new())
        };
        let runs = std::cell::Cell::new(0u32);
        let running = || {
            runs.set(runs.get() + 1);
            let liveness = if runs.get() < 4 {
                Liveness::Running
            } else {
                Liveness::Stopped
            };
            async move { liveness }
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(open, "c1", &session, running, TINY, stop).await;
        assert!(held_at_fourth.get(), "three empty attempts hold the heads");
        assert!(
            !session.heads_held(),
            "the stopped container releases them once its log is read"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pump_that_gives_up_while_the_container_runs_holds_the_heads() {
        // SG88: the marker's folder is gone, so the session refuses every line. The pump ends while the
        // container runs, and the lease's heads must stay held, with no line kept.
        let dir = tempfile::tempdir().unwrap();
        let marker_dir = dir.path().join("gone");
        std::fs::create_dir(&marker_dir).unwrap();
        let session = pump_session(&marker_dir);
        std::fs::remove_dir_all(&marker_dir).unwrap();
        let lines: Vec<i64> = (1..=2).collect();
        let open = |since: i64| tokio_stream::iter(docker_lines(&lines, since));
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Running },
            TINY,
            stop,
        )
        .await;
        assert_eq!(session.issued(Stream::Stdout), 0, "no line is kept");
        assert!(
            session.heads_held(),
            "a pump that gives up while the container runs holds the heads"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_dropped_pump_keeps_the_heads_held() {
        // SG88: a pump that gives up while the container runs does not release the mark on the way out.
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        {
            let mark = UnreadableMark::new(&session);
            mark.hold();
        }
        assert!(session.heads_held(), "a drop must not release the mark");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_container_releases_the_heads_once_its_log_is_read_to_the_end() {
        // The mark is released on every way out of the pump, not only when a line is read.
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let mut attempts = 0;
        let open = |_since: i64| {
            attempts += 1;
            let frames: Vec<Result<LogFrame, LogCaptureError>> = if attempts <= 3 {
                vec![Err(LogCaptureError::Source("docker down".into()))]
            } else {
                Vec::new()
            };
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        assert!(!session.heads_held(), "a pump that is gone holds nothing");
    }

    /// Failed reopens declare no loss (SG66): ten refused attempts, then the rest of the log, give
    /// each line once and no gap.
    #[tokio::test(flavor = "multi_thread")]
    async fn failed_attempts_declare_no_gap() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=3).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            let frames: Vec<Result<LogFrame, LogCaptureError>> = match attempts {
                1 => {
                    let mut frames: Vec<_> =
                        docker_lines(&lines, since).into_iter().take(2).collect();
                    frames.push(Err(LogCaptureError::Source("cut".into())));
                    frames
                }
                2..=10 => vec![Err(LogCaptureError::Source("docker down".into()))],
                _ => docker_lines(&lines, since),
            };
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        assert_eq!(attempts, 11, "ten failed attempts, then the rest");
        assert_eq!(
            session.issued(Stream::Stdout),
            3,
            "three lines, no gap declared for the failed attempts"
        );
    }

    /// A state read that fails is a retry, not the end of the logs (SG59): the stream reopens.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreadable_state_reopens_instead_of_ending() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=3).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            tokio_stream::iter(docker_lines(&lines, since))
        };
        let calls = std::cell::Cell::new(0);
        let running = || {
            let call = calls.get();
            calls.set(call + 1);
            async move {
                if call == 0 {
                    Liveness::Unknown
                } else {
                    Liveness::Stopped
                }
            }
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(open, "c1", &session, running, TINY, stop).await;
        assert_eq!(attempts, 2, "an unreadable state reopens once");
        assert_eq!(session.issued(Stream::Stdout), 3, "no line written twice");
    }

    /// Any number of cuts in a row does not stop the pump while the container runs (SG59).
    #[tokio::test(flavor = "multi_thread")]
    async fn many_cuts_in_a_row_do_not_stop_the_pump() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let lines: Vec<i64> = (1..=30).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            let mut frames = docker_lines(&lines, since);
            if attempts <= 25 {
                // Two lines, then a cut: each attempt gets one line further.
                frames.truncate(2);
                frames.push(Err(LogCaptureError::Source("cut".into())));
            }
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(
            open,
            "c1",
            &session,
            || async { Liveness::Stopped },
            TINY,
            stop,
        )
        .await;
        assert_eq!(
            session.issued(Stream::Stdout),
            30,
            "all thirty lines, once each"
        );
        assert_eq!(attempts, 26, "twenty-five cuts, then the rest");
    }
}
