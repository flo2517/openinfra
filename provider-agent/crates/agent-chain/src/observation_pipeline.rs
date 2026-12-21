//! The Agent's observation pipeline (ADR-053 Amendment 4, issue #343): a bounded
//! queue between the workload's log and metric capture and the durable batch writer.
//!
//! Producers never wait. [`PipelineSender::offer`] is a non-blocking send: when the
//! queue is full, the record is counted as dropped and the call returns at once, so
//! a slow or failing store cannot slow a workload or the Agent.
//!
//! The worker owns the [`BatchWriter`]. Each stream's sequence numbers are contiguous
//! from the producer. When the worker sees a jump, the missing range was dropped, and
//! it declares that range as a [`GapRecord`] inside the next batch, with the dropped
//! record and byte counts. The tenant therefore sees a declared gap, never a silent one.
//!
//! If a batch cannot be written after [`MAX_WRITE_ATTEMPTS`] tries, the worker writes
//! its range as a batch with no records and one gap that covers the whole range. The
//! chain still advances without a fork, and the loss is declared.
//!
//! Off by default: see [`ObservationSettings::enabled`] in `agent-core`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use agent_core::observation::{GapRecord, Record, Stream};
use tracing::warn;

use crate::observation_chain::{BatchStore, BatchWriter, ChainError};
use crate::observation_seal::BatchHeader;

/// The object a provider's key statement is published under, in the store's root.
/// The Go reader fetches this name, so it is fixed here.
pub const STATEMENT_OBJECT: &str = "provider-key/statement-v1.bin";

/// Tries per batch before its range is declared lost.
pub const MAX_WRITE_ATTEMPTS: u32 = 3;

/// Tries per statement publish.
pub const STATEMENT_ATTEMPTS: u32 = 5;

/// Dropped records and bytes that no batch has declared yet, shared by the producers
/// and the worker.
#[derive(Debug, Default)]
struct Drops {
    records: AtomicU64,
    bytes: AtomicU64,
}

/// The result of [`PipelineSender::offer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    Queued,
    Dropped,
}

/// The producer side of one stream's pipeline. Cheap to clone.
#[derive(Clone)]
pub struct PipelineSender {
    tx: SyncSender<Record>,
    drops: Arc<Drops>,
}

impl PipelineSender {
    /// Queues a record without waiting. A full or closed queue drops it and counts it.
    pub fn offer(&self, record: Record) -> Offer {
        match self.tx.try_send(record) {
            Ok(()) => Offer::Queued,
            Err(TrySendError::Full(record)) | Err(TrySendError::Disconnected(record)) => {
                self.drops.records.fetch_add(1, Ordering::Relaxed);
                self.drops
                    .bytes
                    .fetch_add(record.payload.len() as u64, Ordering::Relaxed);
                Offer::Dropped
            }
        }
    }

    /// Records dropped and not yet declared in a batch.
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

/// Starts one stream's pipeline: the bounded queue and its worker thread. The worker
/// returns the writer when the last sender is dropped, after flushing.
pub fn spawn<S>(
    writer: BatchWriter<S>,
    header_lease_id: u64,
    stream: Stream,
    config: PipelineConfig,
) -> (PipelineSender, JoinHandle<BatchWriter<S>>)
where
    S: BatchStore + Send + 'static,
{
    let (tx, rx) = mpsc::sync_channel(config.queue_capacity.max(1));
    let drops = Arc::new(Drops::default());
    let worker_drops = Arc::clone(&drops);
    let handle =
        thread::spawn(move || run(writer, rx, &worker_drops, header_lease_id, stream, config));
    (PipelineSender { tx, drops }, handle)
}

/// The batch being filled, not yet written.
#[derive(Default)]
struct Pending {
    first: Option<u64>,
    last: u64,
    records: Vec<Record>,
    gaps: Vec<GapRecord>,
    /// True once the range has been converted into a declared loss.
    lost: bool,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
}

fn run<S: BatchStore>(
    mut writer: BatchWriter<S>,
    rx: Receiver<Record>,
    drops: &Drops,
    lease_id: u64,
    stream: Stream,
    config: PipelineConfig,
) -> BatchWriter<S> {
    // The next sequence the chain expects: after the last recorded batch, or 0.
    let mut expected = writer.recorded().map_or(0, |(last, _)| last + 1);
    let mut pending = Pending::default();
    loop {
        // A declared loss that is still unwritten holds the worker here, so the next
        // batch cannot overlap it. Producers keep dropping and counting meanwhile.
        while pending.lost {
            flush(&mut writer, &mut pending, lease_id, stream);
            if pending.lost {
                thread::sleep(config.flush_interval);
            }
        }
        match rx.recv_timeout(config.flush_interval) {
            Ok(record) => {
                if record.sequence < expected {
                    // Already covered by a recorded batch, or a repeat: nothing new.
                    continue;
                }
                if record.sequence > expected {
                    // The hole is exactly the records the queue dropped for this stream.
                    let dropped_records = record.sequence - expected;
                    let dropped_bytes = drops.bytes.swap(0, Ordering::Relaxed);
                    let _ = drops
                        .records
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                            Some(n.saturating_sub(dropped_records))
                        });
                    pending.first.get_or_insert(expected);
                    pending.gaps.push(GapRecord {
                        stream,
                        first_sequence: expected,
                        last_sequence: record.sequence - 1,
                        dropped_records,
                        dropped_bytes,
                    });
                }
                pending.first.get_or_insert(record.sequence);
                pending.last = record.sequence;
                expected = record.sequence + 1;
                pending.records.push(record);
                if pending.records.len() >= config.batch_records {
                    flush(&mut writer, &mut pending, lease_id, stream);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                flush(&mut writer, &mut pending, lease_id, stream);
            }
            Err(RecvTimeoutError::Disconnected) => {
                // One last try at shutdown. A batch the store still refuses stays unwritten,
                // and that is logged: it is not declared, so the next start must be told.
                flush(&mut writer, &mut pending, lease_id, stream);
                if !pending.is_empty() {
                    warn!(
                        first = ?pending.first,
                        "observation batch not written at shutdown"
                    );
                }
                return writer;
            }
        }
    }
}

/// Writes the pending batch. On failure it keeps the batch and retries on the next
/// flush, and after [`MAX_WRITE_ATTEMPTS`] it turns the range into a declared loss.
fn flush<S: BatchStore>(
    writer: &mut BatchWriter<S>,
    pending: &mut Pending,
    lease_id: u64,
    stream: Stream,
) {
    if pending.is_empty() {
        return;
    }
    let Some(first) = pending.first else { return };
    let header = BatchHeader {
        lease_id,
        stream,
        first_sequence: first,
        last_sequence: pending.last,
    };
    for attempt in 1..=MAX_WRITE_ATTEMPTS {
        match writer.write(header, &pending.records, &pending.gaps) {
            Ok(_) => {
                *pending = Pending::default();
                return;
            }
            Err(error) => {
                warn!(%error, attempt, "observation batch write failed");
                thread::sleep(Duration::from_millis(50 * u64::from(attempt)));
            }
        }
    }
    if pending.lost {
        // Already a declared loss and still unwritten: keep it for the next flush.
        return;
    }
    let count = pending.last - first + 1;
    let bytes: u64 = pending
        .records
        .iter()
        .map(|record| record.payload.len() as u64)
        .sum();
    warn!(
        first,
        last = pending.last,
        "observation range declared lost"
    );
    pending.records.clear();
    pending.gaps = vec![GapRecord {
        stream,
        first_sequence: first,
        last_sequence: pending.last,
        dropped_records: count,
        dropped_bytes: bytes,
    }];
    pending.lost = true;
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
                thread::sleep(Duration::from_millis(100 * u64::from(attempt)));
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

    fn writer(f: &Fixture, store: Arc<MemoryStore>) -> BatchWriter<Arc<MemoryStore>> {
        let signer = CompositeKeyPair::from_seed(ParamSet::Composite65, &f.signer.seed()).unwrap();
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
        let bytes = store.get(name).unwrap().unwrap();
        let sealed = decode_sealed(&bytes).unwrap();
        open_batch(&f.secret, &GENESIS, &f.signer.public_key(), &sealed).unwrap()
    }

    #[test]
    fn a_full_queue_drops_the_record_at_once_and_counts_it() {
        let (tx, _rx) = mpsc::sync_channel(1);
        let sender = PipelineSender {
            tx,
            drops: Arc::new(Drops::default()),
        };
        assert_eq!(sender.offer(record(0)), Offer::Queued);
        assert_eq!(sender.offer(record(1)), Offer::Dropped);
        assert_eq!(sender.offer(record(2)), Offer::Dropped);
        assert_eq!(sender.undeclared_drops(), (2, 2 * "line 1".len() as u64));
    }

    #[test]
    fn a_jump_in_sequence_is_declared_as_a_gap_in_the_next_batch() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let (sender, handle) = spawn(
            writer(&f, Arc::clone(&store)),
            LEASE,
            Stream::Stdout,
            config(2),
        );
        // Records 3 and 4 were dropped by the queue: the producer counted them.
        sender.drops.records.fetch_add(2, Ordering::Relaxed);
        sender.drops.bytes.fetch_add(7, Ordering::Relaxed);
        for sequence in [0, 1, 2, 5] {
            assert_eq!(sender.offer(record(sequence)), Offer::Queued);
        }
        drop(sender);
        let writer = handle.join().unwrap();
        assert_eq!(writer.recorded().map(|(last, _)| last), Some(5));

        let names = store.names();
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
    }

    #[test]
    fn a_batch_the_store_refuses_is_declared_lost_and_the_chain_does_not_fork() {
        let f = fixture();
        let store = Arc::new(FlakyStore {
            inner: MemoryStore::new(),
            failures: AtomicU32::new(MAX_WRITE_ATTEMPTS),
        });
        let writer = BatchWriter::open(
            Arc::clone(&store),
            f.dir.path().to_path_buf(),
            true,
            f.recipient.clone(),
            GENESIS,
            CompositeKeyPair::from_seed(ParamSet::Composite65, &f.signer.seed()).unwrap(),
        )
        .unwrap();
        let (sender, handle) = spawn(writer, LEASE, Stream::Stdout, config(2));
        for sequence in [0, 1, 2] {
            sender.offer(record(sequence));
        }
        drop(sender);
        handle.join().unwrap();

        let names = store.inner.names();
        assert_eq!(names.len(), 2, "the lost range, then the record after it");
        let lost = opened(&f, &store.inner, &names[0]);
        assert!(lost.records.is_empty());
        assert_eq!(lost.gaps.len(), 1);
        assert_eq!(lost.gaps[0].first_sequence, 0);
        assert_eq!(lost.gaps[0].last_sequence, 1);
        assert_eq!(lost.gaps[0].dropped_records, 2);
        let after = opened(&f, &store.inner, &names[1]);
        assert_eq!(after.header.first_sequence, 2);
        assert_eq!(after.records.len(), 1);
        // The record after the loss links to the loss batch, so there is no fork.
        let lost_sealed = decode_sealed(&store.inner.get(&names[0]).unwrap().unwrap()).unwrap();
        assert_eq!(after.previous_digest, batch_link(&lost_sealed));
    }

    #[test]
    fn a_restart_resumes_the_chain_after_the_recorded_batch() {
        let f = fixture();
        let store = Arc::new(MemoryStore::new());
        let (sender, handle) = spawn(
            writer(&f, Arc::clone(&store)),
            LEASE,
            Stream::Stdout,
            config(8),
        );
        for sequence in [0, 1] {
            sender.offer(record(sequence));
        }
        drop(sender);
        handle.join().unwrap();

        // The Agent restarts: a new writer reads the durable state and continues.
        let (sender, handle) = spawn(
            writer(&f, Arc::clone(&store)),
            LEASE,
            Stream::Stdout,
            config(8),
        );
        for sequence in [0, 1, 2] {
            // 0 and 1 are repeats of the recorded batch and are skipped.
            sender.offer(record(sequence));
        }
        drop(sender);
        handle.join().unwrap();

        let names = store.names();
        assert_eq!(names.len(), 2);
        let first = decode_sealed(&store.get(&names[0]).unwrap().unwrap()).unwrap();
        let second: OpenedBatch = opened(&f, &store, &names[1]);
        assert_eq!(second.header.first_sequence, 2);
        assert_eq!(second.previous_digest, batch_link(&first));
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
