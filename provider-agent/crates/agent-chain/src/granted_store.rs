//! The Agent's writer of tenant logs to storage nodes (ADR-068 Amendment 2, ADR-053).
//!
//! The observation writer hands every sealed batch and every head to a [`BatchStore`]. This
//! store only queues them: `put` never waits on the network, so the workload never waits for
//! logs. A drain task sends the queue to the storage nodes under the write grant the tenant
//! issued, and retries what may pass later.
//!
//! The queue is bounded. When it is full, the oldest object is dropped and the gap is counted,
//! so a full node, an expired grant or a long outage cost log objects, never memory or the
//! workload. Nothing here reads chain state or signs; the grant is the tenant's signature.
//!
//! Off by default: [`GrantedStore::start`] returns `None` unless the setting is on and a grant
//! is present.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Notify;

use agent_storage::client::{
    put_granted_one, ClientIdentity, GrantedRefusal, NodeTarget, WRITE_QUORUM,
};
use agent_storage::storagev1::WriteGrant;

use crate::observation_chain::{BatchStore, ChainError};

/// Default bound on queued bytes. A fixed bound, not a rate: the queue never grows past it.
pub const DEFAULT_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// Retry pace for refusals that may pass later: doubles from `min` up to `max`.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    pub min: Duration,
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            min: Duration::from_secs(1),
            max: Duration::from_secs(60),
        }
    }
}

/// Whether a refusal from a node can never pass. Everything else (busy or unreachable nodes,
/// timeouts, an expired or over-quota grant) may pass later, so the object stays queued until
/// the bound drops it.
pub fn is_final(refusal: &GrantedRefusal) -> bool {
    matches!(
        refusal.code,
        tonic::Code::AlreadyExists | tonic::Code::InvalidArgument
    )
}

struct Queued {
    name: String,
    bytes: Arc<Vec<u8>>,
}

/// The bounded queue. Dropping the oldest keeps the newest, which is what a reader needs to
/// see where the stream stopped.
#[derive(Default)]
pub struct Buffer {
    items: VecDeque<Queued>,
    bytes: usize,
    max_bytes: usize,
    dropped: u64,
    last_dropped: Option<String>,
}

impl Buffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            ..Self::default()
        }
    }

    pub fn push(&mut self, name: &str, bytes: Vec<u8>) {
        self.bytes += bytes.len();
        self.items.push_back(Queued {
            name: name.to_string(),
            bytes: Arc::new(bytes),
        });
        while self.bytes > self.max_bytes {
            let Some(oldest) = self.items.pop_front() else {
                break;
            };
            self.bytes -= oldest.bytes.len();
            self.record_gap(oldest.name);
        }
    }

    fn record_gap(&mut self, name: String) {
        self.dropped += 1;
        self.last_dropped = Some(name);
    }

    fn front(&self) -> Option<(String, Arc<Vec<u8>>)> {
        self.items
            .front()
            .map(|q| (q.name.clone(), Arc::clone(&q.bytes)))
    }

    /// Removes the front object only if it is still `name`: the drain may have been overtaken
    /// by a drop, and must not remove the wrong object.
    fn settle(&mut self, name: &str) {
        if self.items.front().is_some_and(|q| q.name == name) {
            if let Some(q) = self.items.pop_front() {
                self.bytes -= q.bytes.len();
            }
        }
    }

    /// Counts a final refusal as a gap and removes the object.
    fn reject(&mut self, name: &str) {
        if self.items.front().is_some_and(|q| q.name == name) {
            self.settle(name);
            self.record_gap(name.to_string());
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Objects dropped for the bound or refused for good.
    pub fn gaps(&self) -> u64 {
        self.dropped
    }

    pub fn last_gap(&self) -> Option<&str> {
        self.last_dropped.as_deref()
    }
}

/// One object written to the storage nodes. Implemented by the quorum writer below and by
/// test fakes.
#[async_trait]
pub trait Putter: Send + Sync {
    async fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), GrantedRefusal>;
}

#[async_trait]
impl<T: Putter + ?Sized> Putter for Arc<T> {
    async fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), GrantedRefusal> {
        (**self).put_object(name, bytes).await
    }
}

/// Writes one object to every node and succeeds when a write quorum accepted it.
pub struct QuorumPutter {
    pub targets: Vec<NodeTarget>,
    pub identity: ClientIdentity,
    pub grant: WriteGrant,
    pub call_timeout: Duration,
}

#[async_trait]
impl Putter for QuorumPutter {
    async fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), GrantedRefusal> {
        let mut accepted = 0;
        let mut last = None;
        for target in &self.targets {
            match put_granted_one(
                target,
                &self.identity,
                &self.grant,
                name,
                bytes,
                self.call_timeout,
            )
            .await
            {
                Ok(_) => accepted += 1,
                Err(refusal) => {
                    // A final refusal from any node ends the object: a node that says the name
                    // holds other bytes will not change its answer.
                    if is_final(&refusal) {
                        return Err(refusal);
                    }
                    last = Some(refusal);
                }
            }
        }
        if accepted >= WRITE_QUORUM {
            return Ok(());
        }
        Err(last.unwrap_or(GrantedRefusal {
            code: tonic::Code::Unavailable,
            message: "no storage node is configured".to_string(),
        }))
    }
}

/// The queue the observation writer writes into.
pub struct GrantedStore {
    buffer: Mutex<Buffer>,
    wake: Notify,
}

impl GrantedStore {
    /// Starts the drain and returns the store, or `None` when logs are off: the setting is off,
    /// there is no grant, or there are no nodes. Must run inside a tokio runtime when it returns
    /// a store.
    pub fn start<P: Putter + 'static>(
        enabled: bool,
        has_grant: bool,
        node_count: usize,
        max_bytes: usize,
        putter: P,
        backoff: Backoff,
    ) -> Option<Arc<Self>> {
        // Fewer nodes than a write quorum could never store an object, so the writer stays off.
        if !enabled || !has_grant || node_count < WRITE_QUORUM {
            return None;
        }
        let store = Arc::new(Self {
            buffer: Mutex::new(Buffer::new(max_bytes)),
            wake: Notify::new(),
        });
        let drain = Arc::clone(&store);
        tokio::spawn(async move { drain.run(&putter, backoff).await });
        Some(store)
    }

    /// Counts and state for the Agent's status: queued objects, queued bytes, gaps and the last
    /// dropped name.
    pub fn snapshot(&self) -> (usize, usize, u64, Option<String>) {
        let buffer = self.buffer.lock().unwrap();
        (
            buffer.len(),
            buffer.bytes(),
            buffer.gaps(),
            buffer.last_gap().map(str::to_string),
        )
    }

    async fn run<P: Putter>(&self, putter: &P, backoff: Backoff) {
        let mut wait = backoff.min;
        loop {
            let next = self.buffer.lock().unwrap().front();
            let Some((name, bytes)) = next else {
                self.wake.notified().await;
                continue;
            };
            match putter.put_object(&name, &bytes).await {
                Ok(()) => {
                    self.buffer.lock().unwrap().settle(&name);
                    wait = backoff.min;
                }
                Err(refusal) if is_final(&refusal) => {
                    self.buffer.lock().unwrap().reject(&name);
                    wait = backoff.min;
                }
                Err(_) => {
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(backoff.max);
                }
            }
        }
    }
}

impl BatchStore for GrantedStore {
    /// Queues the object and returns at once. A later put of the same bytes is accepted; the
    /// queue has no read-back, so `get` reports nothing stored here.
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
        self.buffer.lock().unwrap().push(name, bytes.to_vec());
        self.wake.notify_one();
        Ok(())
    }

    fn get(&self, _name: &str) -> Result<Option<Vec<u8>>, ChainError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn refusal(code: tonic::Code) -> GrantedRefusal {
        GrantedRefusal {
            code,
            message: "refused".into(),
        }
    }

    #[test]
    fn a_full_queue_drops_the_oldest_and_keeps_the_newest_in_order() {
        let mut buffer = Buffer::new(10);
        buffer.push("a", vec![0; 4]);
        buffer.push("b", vec![0; 4]);
        buffer.push("c", vec![0; 4]);
        assert_eq!(buffer.gaps(), 1);
        assert_eq!(buffer.last_gap(), Some("a"));
        assert_eq!(buffer.len(), 2);
        assert!(buffer.bytes() <= 10);
        assert_eq!(buffer.front().unwrap().0, "b");
    }

    #[test]
    fn an_object_larger_than_the_bound_is_dropped_and_counted() {
        let mut buffer = Buffer::new(8);
        buffer.push("big", vec![0; 9]);
        assert!(buffer.is_empty());
        assert_eq!(buffer.gaps(), 1);
        assert_eq!(buffer.last_gap(), Some("big"));
    }

    #[test]
    fn a_settle_for_an_object_already_dropped_removes_nothing() {
        let mut buffer = Buffer::new(4);
        buffer.push("a", vec![0; 4]);
        buffer.push("b", vec![0; 4]);
        buffer.settle("a");
        assert_eq!(buffer.len(), 1);
        assert_eq!(buffer.front().unwrap().0, "b");
    }

    #[test]
    fn only_already_exists_and_invalid_argument_are_final() {
        assert!(is_final(&refusal(tonic::Code::AlreadyExists)));
        assert!(is_final(&refusal(tonic::Code::InvalidArgument)));
        assert!(!is_final(&refusal(tonic::Code::PermissionDenied)));
        assert!(!is_final(&refusal(tonic::Code::ResourceExhausted)));
        assert!(!is_final(&refusal(tonic::Code::Unavailable)));
    }

    #[test]
    fn the_store_is_off_without_the_setting_or_a_grant() {
        struct Never;
        #[async_trait]
        impl Putter for Never {
            async fn put_object(&self, _: &str, _: &[u8]) -> Result<(), GrantedRefusal> {
                unreachable!("off means nothing is sent")
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let b = Backoff::default();
            assert!(GrantedStore::start(false, true, 3, 1024, Never, b).is_none());
            assert!(GrantedStore::start(true, false, 3, 1024, Never, b).is_none());
            assert!(GrantedStore::start(true, true, WRITE_QUORUM - 1, 1024, Never, b).is_none());
        });
    }

    struct Flaky {
        calls: AtomicUsize,
        refuse_first: usize,
        code: tonic::Code,
        sent: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Putter for Flaky {
        async fn put_object(&self, name: &str, _: &[u8]) -> Result<(), GrantedRefusal> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.refuse_first {
                return Err(refusal(self.code));
            }
            self.sent.lock().unwrap().push(name.to_string());
            Ok(())
        }
    }

    fn fast() -> Backoff {
        Backoff {
            min: Duration::from_millis(1),
            max: Duration::from_millis(2),
        }
    }

    async fn settled(store: &GrantedStore) {
        for _ in 0..2000 {
            if store.buffer.lock().unwrap().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("the queue did not drain");
    }

    #[tokio::test]
    async fn a_busy_node_is_retried_and_every_object_lands_in_order() {
        let putter = Arc::new(Flaky {
            calls: AtomicUsize::new(0),
            refuse_first: 3,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let store =
            GrantedStore::start(true, true, 3, 1 << 20, Arc::clone(&putter), fast()).unwrap();
        store.put("o/1", b"x").unwrap();
        store.put("o/2", b"y").unwrap();
        settled(&store).await;
        assert_eq!(*putter.sent.lock().unwrap(), vec!["o/1", "o/2"]);
        assert_eq!(
            store.snapshot().2,
            0,
            "a refusal that passes later is no gap"
        );
    }

    #[tokio::test]
    async fn an_expired_grant_keeps_the_queue_bounded_and_counts_the_gap() {
        let putter = Arc::new(Flaky {
            calls: AtomicUsize::new(0),
            refuse_first: usize::MAX,
            code: tonic::Code::PermissionDenied,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(true, true, 3, 10, Arc::clone(&putter), fast()).unwrap();
        for i in 0..8 {
            store.put(&format!("o/{i}"), &[0; 4]).unwrap();
        }
        let (queued, bytes, gaps, last) = store.snapshot();
        assert!(bytes <= 10, "the queue stays within its bound");
        assert!(queued <= 2);
        assert!(gaps >= 6, "the dropped objects are recorded as a gap");
        assert_eq!(last.as_deref(), Some("o/5"));
        assert!(putter.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_already_existing_name_is_a_gap_and_the_queue_moves_on() {
        let putter = Arc::new(Flaky {
            calls: AtomicUsize::new(0),
            refuse_first: 1,
            code: tonic::Code::AlreadyExists,
            sent: Mutex::new(Vec::new()),
        });
        let store =
            GrantedStore::start(true, true, 3, 1 << 20, Arc::clone(&putter), fast()).unwrap();
        store.put("o/bad", b"x").unwrap();
        store.put("o/good", b"y").unwrap();
        settled(&store).await;
        assert_eq!(*putter.sent.lock().unwrap(), vec!["o/good"]);
        assert_eq!(store.snapshot().2, 1);
    }

    #[test]
    fn put_never_waits_and_get_reports_nothing_stored_here() {
        let store = GrantedStore {
            buffer: Mutex::new(Buffer::new(16)),
            wake: Notify::new(),
        };
        store.put("o/9", b"abc").unwrap();
        assert_eq!(store.snapshot().0, 1);
        assert_eq!(store.get("o/9").unwrap(), None);
    }
}
