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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_chain::granted_store::{Backoff, Expiry, QuorumPutter};
use agent_chain::hybridkem::PublicKey;
use agent_chain::log_grant_part::LogGrantPart;
use agent_chain::log_session::{
    start_session, LeaseLogSession, SessionError, SessionSpec, StreamWriter,
};
use agent_chain::observation_chain::{create_stream, BatchWriter};
use agent_chain::observation_pipeline::{PipelineConfig, PipelineSlots};
use agent_core::composite::CompositeKeyPair;
use agent_core::observation::{Record, Stream};
use agent_executor::observation_logs::{container_log_frames, pump_container_logs_into};
use agent_storage::client::NodeTarget;
use agent_storage::reader::ed25519_client_identity;
use bollard::Docker;
use tokio::sync::oneshot;

use crate::log_grant::{check_live, GrantRefusal, WRITE_QUORUM};
use crate::log_observer::{LogSink, SessionStarter, StartError};

/// Bytes a pump keeps for one line before it cuts it, and the cap on one read (bounded memory).
const LINE_CAP: usize = 16 * 1024;
const BYTE_CAP: usize = 64 * 1024;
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
    /// The chain's genesis hash.
    fn genesis(&self) -> [u8; 32];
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

fn refusal(error: GrantRefusal) -> StartError {
    match error {
        GrantRefusal::NoFinalizedHeight | GrantRefusal::NotEnoughNodes => {
            StartError::Refused(format!("{error:?}"))
        }
        other => StartError::Final(format!("{other:?}")),
    }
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
        let finalized = self.sources.finalized();
        let now = self.sources.now_unix();
        let expiry = check_live(
            &part,
            lease_id,
            &self.config.agent,
            finalized.map(|(height, _)| height),
            now,
        )
        .map_err(refusal)?;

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
        let recipient = PublicKey::from_bytes(&part.recipient)
            .map_err(|error| StartError::Final(format!("the recipient key is refused: {error}")))?;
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
        let max_bytes = agent_storage::write::verify_grant(&part.grant)
            .map(|verified| usize::try_from(verified.body.max_total_bytes).unwrap_or(usize::MAX))
            .unwrap_or(usize::MAX);

        let genesis = self.sources.genesis();
        let base = self.config.base_dir.join(lease_id.to_string());
        let signer = Arc::clone(&self.config.signer);
        let open_writers = move |store: Arc<agent_chain::granted_store::GrantedStore>| {
            let mut writers = Vec::with_capacity(2);
            for stream in [Stream::Stdout, Stream::Stderr] {
                let dir = base.join(stream_folder(stream));
                if !dir.join("chain.json").exists() {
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
        let frames = container_log_frames(&docker, &container);
        let mut sequences = [0u64; 2];
        let push = |stream: Stream, received_at: u64, payload: Vec<u8>| {
            // Logs carry stdout and stderr only; any other stream is refused, never counted.
            let index = match stream {
                Stream::Stdout => 0,
                Stream::Stderr => 1,
                Stream::Metrics => return Err(agent_core::observation::ObservationError::Terminated),
            };
            let sequence = sequences[index];
            sequences[index] = sequence
                .checked_add(1)
                .ok_or(agent_core::observation::ObservationError::SequenceExhausted)?;
            // A full or closed queue drops the line inside the session; the pump never waits on it.
            let _ = session.offer(Record {
                stream,
                sequence,
                received_at_ms: received_at,
                payload,
            });
            Ok(sequence)
        };
        tokio::select! {
            result = pump_container_logs_into(push, BYTE_CAP, frames, LINE_CAP, now_ms) => {
                if let Err(error) = result {
                    tracing::warn!(container_id = container.as_str(), %error, "tenant logs: the pump ended with an error");
                }
            }
            _ = stop => {}
        }
    });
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
        fn genesis(&self) -> [u8; 32] {
            [9; 32]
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
    fn a_grant_at_or_past_its_expiry_height_is_final() {
        let starter = starter(Some((EXPIRY, [0; 32])), Some(accepted_part()));
        assert!(matches!(
            starter.start(LEASE, "c1"),
            Err(StartError::Final(_))
        ));
    }

    #[test]
    fn a_grant_for_another_lease_is_final() {
        let starter = starter(Some((1, [0; 32])), Some(accepted_part()));
        assert!(matches!(
            starter.start(LEASE + 1, "c1"),
            Err(StartError::Final(_))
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
}
