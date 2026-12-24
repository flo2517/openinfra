//! The production log starter (ADR-053 OW1b): turns a lease's log-grant part into a running session
//! and pumps a container's logs into it. Off until the observation switch: nothing wires it in yet.
//!
//! Every refusal that can change while the container runs is `StartError::Refused` (the observer tries
//! again); one that cannot is `StartError::Final`. Nothing here blocks the executor: the pump runs on
//! its own thread, and the session's stop drains on the observer's stop thread.

// Wired by the observation switch, after security confirms the gates.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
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
use agent_chain::observation_positions::{Restart, RestartFilter};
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
use crate::log_observer::{LogSink, SessionStarter, StartError};

/// Bytes a pump keeps for one line before it cuts it, and the cap on one read (bounded memory).
const LINE_CAP: usize = 16 * 1024;
const BYTE_CAP: usize = 64 * 1024;
/// SG56: the most a session queues, whatever the grant says.
const DEFAULT_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// SG57: written in a lease's folder once its streams are made, so their loss is noticed.
const CREATED_MARKER: &str = "created";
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
    fn grant_part(&self, lease_id: u64) -> Result<Option<LogGrantPart>, String>;
    /// The storage nodes listed at the finalized head, with their current keys.
    fn storage_nodes(&self) -> Result<Vec<StorageNode>, String>;
    /// The finalized height and its block hash, `None` when the chain cannot be read.
    fn finalized(&self) -> Option<(u64, [u8; 32])>;
    /// The genesis the grant is checked against (the signing genesis, as delivery uses it).
    fn genesis(&self) -> Result<[u8; 32], String>;
    /// The lease's consumer: the account whose key signs the grant (SG53).
    fn consumer(&self, lease_id: u64) -> Result<[u8; 32], String>;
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
}

pub struct LogStarter {
    sources: Arc<dyn LogSources>,
    docker: Docker,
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
        slots: Arc<PipelineSlots>,
        config: StarterConfig,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            sources,
            docker,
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

impl SessionStarter for LogStarter {
    fn start(
        &self,
        lease_id: u64,
        container_id: &str,
    ) -> Result<Option<Box<dyn LogSink>>, StartError> {
        let part = match self.sources.grant_part(lease_id) {
            Ok(Some(part)) => part,
            Ok(None) => return Ok(None),
            Err(reason) => return Err(StartError::Refused(reason)),
        };
        let consumer = self
            .sources
            .consumer(lease_id)
            .map_err(StartError::Refused)?;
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
        let open_writers = move |store: Arc<agent_chain::granted_store::GrantedStore>| {
            let mut writers = Vec::with_capacity(2);
            for stream in [Stream::Stdout, Stream::Stderr] {
                if granted_streams & stream_bit(stream) == 0 {
                    continue;
                }
                let dir = base.join(stream_folder(stream));
                if !dir.join("chain.json").exists() {
                    // SG57: a folder made before whose state is gone would restart at zero: refused.
                    if base.join(CREATED_MARKER).exists() {
                        return Err(agent_chain::observation_chain::ChainError::Store(
                            "the stream folder was made before, and its state is gone: not restarted at zero"
                                .to_string(),
                        ));
                    }
                    create_stream(&dir, lease_id, stream)?;
                }
                let writer = BatchWriter::open(
                    Arc::clone(&store),
                    dir.clone(),
                    true,
                    recipient.clone(),
                    genesis,
                    Arc::clone(&signer),
                )?;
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
        ))))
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
    session: Arc<LeaseLogSession>,
    stop: Option<oneshot::Sender<()>>,
    pump: Option<JoinHandle<()>>,
}

impl PumpedSession {
    fn start(session: LeaseLogSession, docker: Docker, container: String) -> Self {
        let session = Arc::new(session);
        let (stop_tx, stop_rx) = oneshot::channel();
        let pump_session = Arc::clone(&session);
        let pump = thread::spawn(move || run_pump(docker, container, pump_session, stop_rx));
        Self {
            session,
            stop: Some(stop_tx),
            pump: Some(pump),
        }
    }
}

impl LogSink for PumpedSession {
    fn stop(mut self: Box<Self>) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(pump) = self.pump.take() {
            let _ = pump.join();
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
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::warn!(container_id = container.as_str(), %error, "tenant logs: no runtime for the pump");
            return;
        }
    };
    runtime.block_on(async {
        let docker = &docker;
        let id = container.as_str();
        let open = move |since: i64| container_log_frames(docker, id, since);
        pump_container(open, &container, &session, stop).await;
    });
}

/// How many times a failed stream is reopened before the container is given up (SG59).
const MAX_REOPENS: u32 = 20;
/// A stream that has worked this long before it failed starts the count again, so reopens are
/// counted per failure, not over the container's whole life (SG59).
const REOPEN_RESET_AFTER: Duration = Duration::from_secs(60);
/// The first wait before a reopen; it doubles up to `REOPEN_MAX_WAIT` (SG59).
const REOPEN_FIRST_WAIT: Duration = Duration::from_millis(500);
const REOPEN_MAX_WAIT: Duration = Duration::from_secs(30);
/// Tries of a seal before the streams are declared as a gap (SG59).
const SEAL_TRIES: u32 = 3;
const SEAL_RETRY_WAIT: Duration = Duration::from_millis(200);

/// Seals both streams of the session now (SG59). False when either could not be sealed.
fn seal_both(session: &LeaseLogSession) -> bool {
    let stdout = session.seal_stream(Stream::Stdout);
    let stderr = session.seal_stream(Stream::Stderr);
    stdout && stderr
}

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

/// Pumps one container's logs, and reopens the stream when it fails (SG59). Each reopen seals what
/// was offered first and resumes after the sealed lines, so no line is written twice. When the seal
/// keeps failing, the reopen starts from now and declares a gap of unknown size on each stream, so
/// the loss is visible and the pump goes on. The pump gives up after `MAX_REOPENS` reopens.
async fn pump_container<F, S>(
    mut open: F,
    container: &str,
    session: &LeaseLogSession,
    stop: oneshot::Receiver<()>,
) where
    F: FnMut(i64) -> S,
    S: tokio_stream::Stream<Item = Result<LogFrame, LogCaptureError>> + Unpin,
{
    let mut stop = Some(stop);
    let mut reopens = 0u32;
    let mut wait = REOPEN_FIRST_WAIT;
    let mut from_now = false;
    let mut attempt_started;
    loop {
        attempt_started = Instant::now();
        // Where each stream of this container resumes (SG52): from its own last sealed line, from
        // the start when the stream never sealed, or as a declared gap when no position is known.
        let now = session.restart_now();
        let restarts = [
            (
                Stream::Stdout,
                if from_now {
                    Restart::Gap
                } else {
                    session.restart_for(Stream::Stdout, container)
                },
            ),
            (
                Stream::Stderr,
                if from_now {
                    Restart::Gap
                } else {
                    session.restart_for(Stream::Stderr, container)
                },
            ),
        ];
        from_now = false;
        let since = restarts
            .iter()
            .map(|(_, restart)| RestartFilter::since(restart, now))
            .min()
            .unwrap_or(0);
        let mut filters = [
            RestartFilter::new(&restarts[0].1, 0, now),
            RestartFilter::new(&restarts[1].1, 1, now),
        ];
        for (stream, restart) in &restarts {
            if *restart == Restart::Gap && !session.declare_gap(*stream) {
                tracing::warn!(container_id = container, "tenant logs: the restart gap was not queued; this container's logs do not resume");
                return;
            }
        }
        let frames = open(since);
        // The session numbers the lines, across containers (SG52). Metrics are not logs and are refused.
        let name: Arc<str> = Arc::from(container);
        let push =
            |stream: Stream, received_at: u64, stamp: Option<DockerTime>, payload: Vec<u8>| {
                if let (Some(index), Some(time)) = (stream_slot(stream), stamp) {
                    let verdict = filters[index].decide(time, &payload);
                    if verdict.gap_before && !session.declare_gap(stream) {
                        return Err(agent_core::observation::ObservationError::Terminated);
                    }
                    if !verdict.offer {
                        return Ok(0);
                    }
                }
                let stamp = stamp.map(|time| LineStamp {
                    container: Arc::clone(&name),
                    time,
                });
                session
                    .offer_line(stream, received_at, stamp, payload)
                    .ok_or(agent_core::observation::ObservationError::Terminated)
            };
        let result = pump_lines(frames, push, &mut stop).await;
        // A position that was never reached at the end of the logs is declared as a gap (SG52).
        for (stream, filter) in [Stream::Stdout, Stream::Stderr]
            .into_iter()
            .zip(filters.iter_mut())
        {
            if filter.finish() {
                session.declare_gap(stream);
            }
        }
        let error = match result {
            Ok(()) => return,
            Err(error) => error,
        };
        // A stream that worked for a while before this failure is a new failure, not the next of a
        // run of them, so the count starts again (SG59).
        if attempt_started.elapsed() >= REOPEN_RESET_AFTER {
            reopens = 0;
            wait = REOPEN_FIRST_WAIT;
        }
        reopens += 1;
        if reopens > MAX_REOPENS {
            // Given up: the loss is declared on each stream, and the Agent's log says so (SG59).
            for stream in [Stream::Stdout, Stream::Stderr] {
                session.declare_gap(stream);
            }
            tracing::error!(container_id = container, %error, reopens, "tenant logs: the stream failed too often; a gap is declared and this container's logs stop");
            return;
        }
        tracing::warn!(container_id = container, %error, reopens, "tenant logs: the stream failed; sealing, then reopening");
        let mut sealed = false;
        for attempt in 0..SEAL_TRIES {
            if seal_both(session) {
                sealed = true;
                break;
            }
            if attempt + 1 < SEAL_TRIES {
                tokio::time::sleep(SEAL_RETRY_WAIT).await;
            }
        }
        if !sealed {
            tracing::warn!(
                container_id = container,
                "tenant logs: the seal failed; the reopen declares a gap"
            );
            from_now = true;
        }
        let stopped = tokio::select! {
            _ = tokio::time::sleep(wait) => false,
            _ = wait_for_stop(&mut stop) => true,
        };
        if stopped {
            return;
        }
        wait = (wait * 2).min(REOPEN_MAX_WAIT);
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
) -> Result<(), LogCaptureError>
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
        result = &mut pump => result.map(|_| ()),
        _ = wait_for_stop(stop) => match tokio::time::timeout(STOP_GRACE, &mut pump).await {
            Ok(result) => result.map(|_| ()),
            Err(_) => {
                tracing::warn!("tenant logs: the stop cut a log stream that was still running");
                Ok(())
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_grant::tests::{accepted_part, agent, EXPIRY, LEASE, NOW};
    use std::sync::Mutex;

    /// Fake sources: the answers are set per test.
    struct FakeSources {
        part: Mutex<Option<LogGrantPart>>,
        finalized: Option<(u64, [u8; 32])>,
        now: u64,
        nodes: Vec<StorageNode>,
    }

    impl LogSources for FakeSources {
        fn grant_part(&self, _lease_id: u64) -> Result<Option<LogGrantPart>, String> {
            Ok(self.part.lock().unwrap_or_else(|p| p.into_inner()).clone())
        }
        fn storage_nodes(&self) -> Result<Vec<StorageNode>, String> {
            Ok(self.nodes.clone())
        }
        fn finalized(&self) -> Option<(u64, [u8; 32])> {
            self.finalized
        }
        fn genesis(&self) -> Result<[u8; 32], String> {
            Ok([9; 32])
        }
        fn consumer(&self, _lease_id: u64) -> Result<[u8; 32], String> {
            Ok(crate::log_grant::tests::consumer())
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
            fn grant_part(&self, _: u64) -> Result<Option<LogGrantPart>, String> {
                Ok(Some(accepted_part()))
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
            fn consumer(&self, _: u64) -> Result<[u8; 32], String> {
                Ok([0xEE; 32])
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

    /// A store that refuses every object, so a batch freezes and its seal cannot succeed.
    struct Refuses;

    #[async_trait::async_trait]
    impl agent_chain::granted_store::Putter for Refuses {
        async fn put_object(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<(), agent_storage::client::GrantedRefusal> {
            Err(agent_storage::client::GrantedRefusal {
                code: tonic::Code::Unavailable,
                message: "refused by the test store".into(),
            })
        }
    }

    fn pump_session(dir: &std::path::Path) -> LeaseLogSession {
        pump_session_with(dir, Accepts)
    }

    fn pump_session_with<P: agent_chain::granted_store::Putter + 'static>(
        dir: &std::path::Path,
        putter: P,
    ) -> LeaseLogSession {
        use agent_chain::granted_store::{Backoff, Expiry};
        use agent_chain::log_session::{start_session, SessionSpec, StreamWriter};
        use agent_chain::observation_chain::BatchWriter;
        use agent_chain::observation_pipeline::PipelineSlots;
        let (recipient, _secret) = agent_chain::hybridkem::generate_keypair().unwrap();
        let signer = Arc::new(
            CompositeKeyPair::generate(agent_core::composite::ParamSet::Composite65).unwrap(),
        );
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

    /// The Docker time of `second` of 2030, in epoch seconds, as `since` is given.
    fn at(second: i64) -> i64 {
        1_893_456_000 + second
    }

    /// One stamped line of container c1, at `second` of 2030.
    fn line(second: i64) -> Result<LogFrame, LogCaptureError> {
        Ok(LogFrame {
            stream: Stream::Stdout,
            bytes: format!("2030-01-01T00:00:{second:02}.000000000Z line {second}\n").into_bytes(),
        })
    }

    /// A cut stream, then the rest from `since` on, as Docker serves them (SG59).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cut_stream_loses_no_line_and_repeats_none() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session(dir.path());
        let all: Vec<i64> = (1..=6).collect();
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            let frames: Vec<Result<LogFrame, LogCaptureError>> = if attempts == 1 {
                let mut cut: Vec<_> = all[..3].iter().map(|s| line(*s)).collect();
                cut.push(Err(LogCaptureError::Source(
                    "the connection was cut".into(),
                )));
                cut
            } else {
                all.iter()
                    .filter(|s| at(**s) >= since)
                    .map(|s| line(*s))
                    .collect()
            };
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(open, "c1", &session, stop).await;
        assert_eq!(
            session.issued(Stream::Stdout),
            6,
            "each of the six lines takes one number, none twice"
        );
    }

    /// A seal that keeps failing gives a declared gap, and the pump goes on (SG59).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_seal_that_keeps_failing_declares_a_gap_and_the_pump_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let session = pump_session_with(dir.path(), Refuses);
        let mut attempts = 0;
        let open = |_since: i64| {
            attempts += 1;
            let frames: Vec<Result<LogFrame, LogCaptureError>> = if attempts == 1 {
                let mut cut: Vec<_> = (1..=3).map(|s| line_at(2020, s)).collect();
                cut.push(Err(LogCaptureError::Source(
                    "the connection was cut".into(),
                )));
                cut
            } else {
                // Docker serves nothing older than the reopen's time, so nothing is read again.
                Vec::new()
            };
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(open, "c1", &session, stop).await;
        assert_eq!(attempts, 2, "the pump reopened after the failed seal");
        assert_eq!(
            session.issued(Stream::Stdout),
            4,
            "three lines and one declared gap; the lines were not written again"
        );
    }

    /// One stamped line at `second` of `year`, of container c1.
    fn line_at(year: i64, second: i64) -> Result<LogFrame, LogCaptureError> {
        Ok(LogFrame {
            stream: Stream::Stdout,
            bytes: format!("{year}-01-01T00:00:{second:02}.000000000Z line {second}\n")
                .into_bytes(),
        })
    }

    /// A seal that fails once and then works loses nothing and declares no gap (SG59).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_seal_that_fails_once_loses_nothing() {
        struct RefusesOnce(std::sync::atomic::AtomicBool);

        #[async_trait::async_trait]
        impl agent_chain::granted_store::Putter for RefusesOnce {
            async fn put_object(
                &self,
                _: &str,
                _: &[u8],
            ) -> Result<(), agent_storage::client::GrantedRefusal> {
                if self.0.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Err(agent_storage::client::GrantedRefusal {
                        code: tonic::Code::Unavailable,
                        message: "refused once".into(),
                    });
                }
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let session = pump_session_with(
            dir.path(),
            RefusesOnce(std::sync::atomic::AtomicBool::new(true)),
        );
        let mut attempts = 0;
        let open = |since: i64| {
            attempts += 1;
            let frames: Vec<Result<LogFrame, LogCaptureError>> = if attempts == 1 {
                let mut cut: Vec<_> = (1..=3).map(line).collect();
                cut.push(Err(LogCaptureError::Source(
                    "the connection was cut".into(),
                )));
                cut
            } else {
                // Docker serves from `since`, which overlaps the last sealed line.
                (1..=3).filter(|s| at(*s) >= since).map(line).collect()
            };
            tokio_stream::iter(frames)
        };
        let (_stop_tx, stop) = oneshot::channel();
        pump_container(open, "c1", &session, stop).await;
        assert_eq!(attempts, 2, "the pump reopened after the cut");
        assert_eq!(
            session.issued(Stream::Stdout),
            3,
            "the three lines, and no declared gap: the seal worked on a retry"
        );
    }
}
