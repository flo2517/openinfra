//! The tenant metrics sampler (ADR-053 §5, #343): one sample per interval for a running container,
//! written on the lease's metrics stream.
//!
//! The sampler reads the container's counters through the engine, with the same call the billing path
//! makes, and never calls `usage_summary`: billing keeps its own meters and totals, and nothing a
//! sample does changes them. A counter that cannot be read is logged and left out of the sample, never
//! written as zero, and the others are still written. A sample with no counter at all is logged and
//! skipped; it never ends the container's logs, and while nothing can be read, only the metrics heads
//! are held.
//!
//! Each sample is three records: `cpu_ns_total` (cumulative CPU nanoseconds), `memory_bytes` (the
//! working set, when Docker reports it) and `egress_bytes_total` (cumulative egress bytes). Storage,
//! ingress and GPU are not sampled, so no record exists for them: a reader says "not available".

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use agent_core::tenant_metrics::MetricRecord;
use agent_executor::{ContainerCounters, ContainerEngine, ExecutorError};

/// How long between two samples of a container. One minute is the interval the tenant reads at.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
/// The most time the read of a sample may take. A read that takes longer is a failed read.
pub const SAMPLE_TIMEOUT: Duration = Duration::from_secs(10);

/// What a sample reads from the engine. A counter the engine cannot give is `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub cpu_total_ns: Option<u64>,
    pub memory_bytes: Option<u64>,
    pub egress_bytes_total: Option<u64>,
}

/// Where the samples go. The session implements it; a test records them.
pub trait SampleSink: Send + Sync {
    /// Numbers one encoded record and queues it on the metrics stream. False when it got no number.
    fn offer(&self, payload: Vec<u8>, at_ms: u64) -> bool;
    /// The sampler cannot read its container: the metrics heads are held.
    fn unreadable(&self);
    /// The sampler reads again: the metrics heads go on.
    fn readable(&self);
}

/// Encodes one sample as its metrics records, in a fixed order. A counter that is not there is not written.
pub fn encode_samples(at_ms: u64, reading: &Reading) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(3);
    let mut push = |metric: &str, value: u64| {
        let record = MetricRecord::Sample {
            metric: metric.to_string(),
            value: i64::try_from(value).unwrap_or(i64::MAX),
            at_ms,
        };
        if let Ok(bytes) = record.encode() {
            out.push(bytes);
        }
    };
    if let Some(cpu) = reading.cpu_total_ns {
        push("cpu_ns_total", cpu);
    }
    if let Some(memory) = reading.memory_bytes {
        push("memory_bytes", memory);
    }
    if let Some(egress) = reading.egress_bytes_total {
        push("egress_bytes_total", egress);
    }
    out
}

/// The counter read a sample makes. The engine answers it; billing is not involved.
#[async_trait::async_trait]
pub trait CounterReads: Send + Sync {
    /// Every counter of one container, from one call to the engine.
    async fn counters(&self, container: &str) -> Result<ContainerCounters, ExecutorError>;
}

/// The executor's own engine answers the read, through the same method the billing path uses
/// for its counters. The sampler calls the method directly: never `usage_summary`.
pub struct EngineReads(pub Arc<dyn ContainerEngine>);

#[async_trait::async_trait]
impl CounterReads for EngineReads {
    async fn counters(&self, container: &str) -> Result<ContainerCounters, ExecutorError> {
        self.0.counters(container).await
    }
}

/// One read of the counters, given up after `SAMPLE_TIMEOUT`. A counter that is not in the answer is
/// `None` and logged; the read fails only when it gives no counter at all.
pub async fn read_counters(
    reads: &dyn CounterReads,
    container: &str,
) -> Result<Reading, ExecutorError> {
    let ContainerCounters { usage, network } =
        tokio::time::timeout(SAMPLE_TIMEOUT, reads.counters(container))
            .await
            .unwrap_or_else(|_| Err(ExecutorError::Engine("the read timed out".to_string())))?;
    match (&usage, &network) {
        (None, None) => {
            return Err(ExecutorError::Engine(
                "the engine gave no counter".to_string(),
            ))
        }
        (Some(_), None) => {
            tracing::warn!(
                container_id = container,
                "tenant metrics: egress could not be read; it is missing from this sample"
            );
        }
        (None, Some(_)) => {
            tracing::warn!(container_id = container, "tenant metrics: CPU and memory could not be read; they are missing from this sample");
        }
        (Some(_), Some(_)) => {}
    }
    Ok(Reading {
        cpu_total_ns: usage.map(|usage| usage.cpu_total_ns),
        memory_bytes: usage.and_then(|usage| usage.memory_bytes),
        egress_bytes_total: network.map(|network| network.egress_bytes_total),
    })
}

/// Runs the sampler for one container until `stop` is signalled or its sender is dropped. The first
/// sample comes one interval after the start. The reads run on `runtime`, the Agent's own: the engine's
/// Docker client is shared with the executor, and over TCP it keeps its connections in a pool. A
/// connection opened on a runtime of the sampler's own would sleep between two samples, and the billing
/// read or the stop that is handed it would wait for the next one. Each failed read is reported once, and the first good
/// read after it reports the sampler readable again, so the counts balance when the sampler ends.
pub fn run_sampler(
    runtime: &tokio::runtime::Handle,
    reads: Arc<dyn CounterReads>,
    container: String,
    sink: Arc<dyn SampleSink>,
    stop: Receiver<()>,
    interval: Duration,
    clock: fn() -> u64,
) {
    let mut unreadable = false;
    loop {
        match stop.recv_timeout(interval) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        match runtime.block_on(read_counters(reads.as_ref(), &container)) {
            Ok(reading) => {
                let at_ms = clock();
                // A record the queue does not take is a hole the pipeline declares. One that gets no number
                // leaves no hole: the metrics heads are held, as for a sample that cannot be read.
                let mut numbered = true;
                for payload in encode_samples(at_ms, &reading) {
                    numbered &= sink.offer(payload, at_ms);
                }
                if numbered && unreadable {
                    sink.readable();
                    unreadable = false;
                } else if !numbered && !unreadable {
                    tracing::warn!(
                        container_id = container.as_str(),
                        "tenant metrics: a sample could not be numbered; the logs go on"
                    );
                    sink.unreadable();
                    unreadable = true;
                }
            }
            Err(error) => {
                tracing::warn!(container_id = container.as_str(), %error, "tenant metrics: a sample could not be read; the logs go on");
                if !unreadable {
                    sink.unreadable();
                    unreadable = true;
                }
            }
        }
    }
    if unreadable {
        sink.readable();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::tenant_metrics::MetricRecord;
    use agent_executor::{ContainerUsage, NetworkCounters};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    fn egress(egress_bytes_total: u64) -> Option<NetworkCounters> {
        Some(NetworkCounters {
            ingress_bytes_total: 0,
            egress_bytes_total,
        })
    }

    /// Reads that come from a script: a counter that moves on each read, and failures for the first
    /// `fail_first` reads.
    struct Script {
        reads: AtomicU64,
        fail_first: u64,
    }

    #[async_trait::async_trait]
    impl CounterReads for Script {
        async fn counters(&self, _container: &str) -> Result<ContainerCounters, ExecutorError> {
            let n = self.reads.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_first {
                return Err(ExecutorError::Engine("the script fails".to_string()));
            }
            Ok(ContainerCounters {
                usage: Some(ContainerUsage {
                    cpu_total_ns: 1_000 * (n + 1),
                    memory_bytes: Some(2_000),
                }),
                network: egress(300),
            })
        }
    }

    /// A sink that records what it is given, in order.
    #[derive(Default)]
    struct Recorder {
        events: Mutex<Vec<String>>,
    }

    impl SampleSink for Recorder {
        fn offer(&self, payload: Vec<u8>, _at_ms: u64) -> bool {
            self.events
                .lock()
                .unwrap()
                .push(format!("offer:{}", payload.len()));
            true
        }
        fn unreadable(&self) {
            self.events.lock().unwrap().push("unreadable".to_string());
        }
        fn readable(&self) {
            self.events.lock().unwrap().push("readable".to_string());
        }
    }

    fn clock() -> u64 {
        42
    }

    fn tests_runtime() -> &'static tokio::runtime::Handle {
        static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RUNTIME
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("a runtime")
            })
            .handle()
    }

    /// Reads through a real Docker client, as the engine's does, that the executor shares.
    struct SharedClient {
        docker: bollard::Docker,
        read: std::sync::mpsc::Sender<()>,
    }

    #[async_trait::async_trait]
    impl CounterReads for SharedClient {
        async fn counters(&self, _container: &str) -> Result<ContainerCounters, ExecutorError> {
            let answer = self.docker.ping().await;
            let _ = self.read.send(());
            answer.map_err(|error| ExecutorError::Engine(error.to_string()))?;
            Ok(ContainerCounters {
                usage: None,
                network: egress(300),
            })
        }
    }

    /// Between two samples, a call the executor makes on the same Docker client is answered at once:
    /// over TCP the client's connections are pooled, so a sample must not leave one asleep in it.
    #[test]
    fn a_sample_never_delays_the_executors_own_docker_calls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = tests_runtime();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("a port");
        let address = format!("http://{}", listener.local_addr().expect("an address"));
        runtime.spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    while matches!(stream.read(&mut request).await, Ok(n) if n > 0) {
                        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK";
                        if stream.write_all(answer).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let docker = bollard::Docker::connect_with_http(&address, 30, bollard::API_DEFAULT_VERSION)
            .expect("a client");
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let reads: Arc<dyn CounterReads> = Arc::new(SharedClient {
            docker: docker.clone(),
            read: read_tx,
        });
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let sampler = std::thread::spawn(move || {
            run_sampler(
                tests_runtime(),
                reads,
                "c1".to_string(),
                Arc::new(Recorder::default()),
                stop_rx,
                Duration::from_secs(3),
                clock,
            )
        });
        read_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("a sample");
        std::thread::sleep(Duration::from_millis(100));
        let answered = runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(1), docker.ping()).await });
        let _ = stop_tx.send(());
        sampler.join().expect("the sampler ends");
        assert!(
            matches!(answered, Ok(Ok(_))),
            "the executor's call waited for the sampler: {answered:?}"
        );
    }

    /// A sink that gives no number, as when the marker's reservation cannot be written.
    #[derive(Default)]
    struct NoNumber(Recorder);

    impl SampleSink for NoNumber {
        fn offer(&self, _payload: Vec<u8>, _at_ms: u64) -> bool {
            false
        }
        fn unreadable(&self) {
            self.0.unreadable();
        }
        fn readable(&self) {
            self.0.readable();
        }
    }

    #[test]
    fn a_sample_that_gets_no_number_holds_the_metrics_heads() {
        let sink = Arc::new(NoNumber::default());
        let for_thread: Arc<dyn SampleSink> = sink.clone();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let sampler = std::thread::spawn(move || {
            run_sampler(
                tests_runtime(),
                Arc::new(Script {
                    reads: AtomicU64::new(0),
                    fail_first: 0,
                }),
                "c1".to_string(),
                for_thread,
                stop_rx,
                Duration::from_millis(5),
                clock,
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(*sink.0.events.lock().unwrap(), vec!["unreadable"]);
        stop_tx.send(()).unwrap();
        sampler.join().unwrap();
    }

    fn decode_all(payloads: &[Vec<u8>]) -> Vec<(String, i64)> {
        payloads
            .iter()
            .map(
                |bytes| match MetricRecord::decode(bytes).expect("a record") {
                    MetricRecord::Sample { metric, value, .. } => (metric, value),
                    other => panic!("expected a sample, got {other:?}"),
                },
            )
            .collect()
    }

    #[test]
    fn a_sample_is_three_records_in_a_fixed_order() {
        let payloads = encode_samples(
            7,
            &Reading {
                cpu_total_ns: Some(5_000),
                memory_bytes: Some(6_000),
                egress_bytes_total: Some(700),
            },
        );
        assert_eq!(
            decode_all(&payloads),
            vec![
                ("cpu_ns_total".to_string(), 5_000),
                ("memory_bytes".to_string(), 6_000),
                ("egress_bytes_total".to_string(), 700),
            ]
        );
    }

    #[test]
    fn a_counter_the_engine_cannot_give_is_not_written() {
        let payloads = encode_samples(
            7,
            &Reading {
                cpu_total_ns: None,
                memory_bytes: None,
                egress_bytes_total: Some(700),
            },
        );
        assert_eq!(
            decode_all(&payloads),
            vec![("egress_bytes_total".to_string(), 700)],
            "only the egress counter is written: a missing counter is absent, never zero"
        );
    }

    #[test]
    fn a_value_above_the_signed_range_is_capped() {
        let payloads = encode_samples(
            7,
            &Reading {
                cpu_total_ns: Some(u64::MAX),
                memory_bytes: None,
                egress_bytes_total: Some(0),
            },
        );
        assert_eq!(decode_all(&payloads)[0].1, i64::MAX);
    }

    #[test]
    fn the_sampler_samples_each_interval_and_stops_when_told() {
        let reads: Arc<dyn CounterReads> = Arc::new(Script {
            reads: AtomicU64::new(0),
            fail_first: 0,
        });
        let sink = Arc::new(Recorder::default());
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let sink_for_thread: Arc<dyn SampleSink> = sink.clone();
        let handle = std::thread::spawn(move || {
            run_sampler(
                tests_runtime(),
                reads,
                "c1".to_string(),
                sink_for_thread,
                stop_rx,
                Duration::from_millis(5),
                clock,
            )
        });
        std::thread::sleep(Duration::from_millis(120));
        stop_tx.send(()).unwrap();
        let joined = std::thread::spawn(move || handle.join());
        std::thread::sleep(Duration::from_millis(100));
        assert!(joined.is_finished(), "the sampler stops promptly when told");
        let events = sink.events.lock().unwrap().clone();
        let offers = events.iter().filter(|e| e.starts_with("offer:")).count();
        assert!(
            offers >= 6,
            "at least two samples of three records: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e == "unreadable"),
            "nothing failed here"
        );
    }

    #[test]
    fn a_failed_read_is_reported_once_and_the_recovery_balances_it() {
        let reads: Arc<dyn CounterReads> = Arc::new(Script {
            reads: AtomicU64::new(0),
            fail_first: 3,
        });
        let sink = Arc::new(Recorder::default());
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let sink_for_thread: Arc<dyn SampleSink> = sink.clone();
        let handle = std::thread::spawn(move || {
            run_sampler(
                tests_runtime(),
                reads,
                "c1".to_string(),
                sink_for_thread,
                stop_rx,
                Duration::from_millis(5),
                clock,
            )
        });
        std::thread::sleep(Duration::from_millis(150));
        stop_tx.send(()).unwrap();
        handle.join().unwrap();
        let events = sink.events.lock().unwrap().clone();
        let unreadable = events.iter().filter(|e| *e == "unreadable").count();
        let readable = events.iter().filter(|e| *e == "readable").count();
        assert_eq!(
            unreadable, 1,
            "three failures in a row are one report: {events:?}"
        );
        assert_eq!(
            readable, unreadable,
            "the counts balance once the sampler reads again"
        );
        let first_unreadable = events.iter().position(|e| e == "unreadable").unwrap();
        let first_readable = events.iter().position(|e| e == "readable").unwrap();
        assert!(first_unreadable < first_readable);
    }

    /// The engine's answer lacks one counter, or never comes.
    enum Broken {
        Egress,
        Usage,
        Hangs,
    }

    #[async_trait::async_trait]
    impl CounterReads for Broken {
        async fn counters(&self, _container: &str) -> Result<ContainerCounters, ExecutorError> {
            let usage = Some(ContainerUsage {
                cpu_total_ns: 5_000,
                memory_bytes: Some(6_000),
            });
            Ok(match self {
                Broken::Egress => ContainerCounters {
                    usage,
                    network: None,
                },
                Broken::Usage => ContainerCounters {
                    usage: None,
                    network: egress(700),
                },
                Broken::Hangs => std::future::pending().await,
            })
        }
    }

    /// The records of one sample taken with `reads`.
    async fn sample_with(reads: Broken) -> Vec<(String, i64)> {
        let reading = read_counters(&reads, "c1")
            .await
            .expect("one counter that cannot be read does not lose the others");
        decode_all(&encode_samples(7, &reading))
    }

    #[tokio::test]
    async fn an_egress_that_cannot_be_read_is_missing_and_the_others_are_written() {
        assert_eq!(
            sample_with(Broken::Egress).await,
            vec![
                ("cpu_ns_total".to_string(), 5_000),
                ("memory_bytes".to_string(), 6_000),
            ],
            "the egress has no record, never a zero"
        );
    }

    #[tokio::test]
    async fn a_usage_that_cannot_be_read_is_missing_and_the_egress_is_written() {
        assert_eq!(
            sample_with(Broken::Usage).await,
            vec![("egress_bytes_total".to_string(), 700)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_that_hangs_is_given_up() {
        read_counters(&Broken::Hangs, "c1")
            .await
            .expect_err("no answer in time");
    }

    /// A sample with a counter missing is still a sample: the metrics heads are not held.
    #[test]
    fn a_missing_counter_does_not_hold_the_metrics_heads() {
        let sink = Arc::new(Recorder::default());
        let for_thread: Arc<dyn SampleSink> = sink.clone();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let sampler = std::thread::spawn(move || {
            run_sampler(
                tests_runtime(),
                Arc::new(Broken::Egress),
                "c1".to_string(),
                for_thread,
                stop_rx,
                Duration::from_millis(5),
                clock,
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        stop_tx.send(()).unwrap();
        sampler.join().unwrap();
        let events = sink.events.lock().unwrap().clone();
        assert!(events.len() >= 2, "samples were written: {events:?}");
        assert!(
            events.iter().all(|event| event.starts_with("offer:")),
            "{events:?}"
        );
    }
}
