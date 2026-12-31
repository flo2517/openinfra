//! The Agent's writer of tenant logs to storage nodes (ADR-068 Amendment 2, ADR-053).
//!
//! The observation writer hands every sealed batch and every head to a [`BatchStore`]. `put`
//! returns `Ok` only once a write quorum of storage nodes holds the object: a batch is declared
//! stored only when it is (SG30), so a crash never leaves a signed chain that covers a batch no
//! node has. `put` runs on the writer's own thread, never on the workload's, so the workload never
//! waits for logs.
//!
//! A drain task sends the queue to the nodes under the write grant the tenant issued. The queue is
//! bounded: when it is full the oldest object is dropped and its waiting `put` fails, so the writer
//! keeps the batch and tries again later. Nothing here reads chain state or signs.
//!
//! Off by default: [`GrantedStore::start`] returns `None` unless the setting is on, a grant is
//! present and there are at least a write quorum of nodes.

use std::collections::VecDeque;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Notify;

use agent_storage::client::{
    put_granted_one, ClientIdentity, GrantedRefusal, NodeTarget, WRITE_QUORUM,
};
use agent_storage::storagev1::WriteGrant;

use crate::observation_chain::{BatchStore, ChainError};

/// The finalized block height now, or `None` when the chain cannot be read. The grant's expiry is a
/// block height: it is compared with this at each use, never with a clock (ADR-068 Amendment 2).
pub type FinalizedHeight = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// When a grant ends: its expiry height, and the reader of the finalized height it is compared with.
#[derive(Clone)]
pub struct Expiry {
    pub height: u64,
    pub finalized: FinalizedHeight,
}

/// Whether the grant may be used at this moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// The finalized height is below the grant's expiry height.
    Live,
    /// The finalized height has reached the grant's expiry height: nothing more is sent.
    Expired,
    /// The finalized height cannot be read: nothing is sent now, and the object waits.
    Unknown,
}

/// Default bound on queued bytes. A fixed bound, not a rate: the queue never grows past it.
pub const DEFAULT_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// Attempts one object gets before it is given up as a gap. A refusal that may pass later is
/// retried, but never for ever: one stream whose grant is missing must not block the others (SG32).
pub const MAX_ATTEMPTS: u32 = 8;

/// The longest a `put` waits for its object's answer. Only a second net: a drain that answers
/// settles every object well before this (SG36).
pub const PUT_WAIT: Duration = Duration::from_secs(600);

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

/// Whether a refusal from one node can never pass for that node. `ALREADY_EXISTS` means the name
/// holds other bytes, `INVALID_ARGUMENT` means the request is malformed, and `PERMISSION_DENIED`
/// means the grant does not cover the stream. Only `PERMISSION_DENIED` at a quorum is final in
/// `decide` (SG32): one stream missing from the grant must not hold the other streams in the queue.
/// Everything else (busy or unreachable nodes, timeouts) may pass.
pub fn is_final(refusal: &GrantedRefusal) -> bool {
    matches!(
        refusal.code,
        tonic::Code::AlreadyExists | tonic::Code::InvalidArgument | tonic::Code::PermissionDenied
    )
}

/// The quorum decision over one object's answers from every node (SG31). Two accepts are a success,
/// whatever the others said. A refusal is final only when a quorum can no longer be reached.
pub fn decide(answers: &[Result<(), GrantedRefusal>], quorum: usize) -> Result<(), GrantedRefusal> {
    let accepted = answers.iter().filter(|a| a.is_ok()).count();
    if accepted >= quorum {
        return Ok(());
    }
    let refusals: Vec<&GrantedRefusal> = answers.iter().filter_map(|a| a.as_ref().err()).collect();
    let final_refusals: Vec<&GrantedRefusal> =
        refusals.iter().copied().filter(|r| is_final(r)).collect();
    if answers.len() - final_refusals.len() < quorum {
        // A quorum can no longer be reached: the object is final. The reason is the first final
        // refusal when there is one; fewer answers than a quorum with none is retryable (no panic).
        // SG38: ALREADY_EXISTS names a fork, so it is the reason when one is among the finals.
        let reason = final_refusals
            .iter()
            .find(|r| r.code == tonic::Code::AlreadyExists)
            .or_else(|| final_refusals.first())
            .map(|r| (*r).clone());
        return Err(reason.unwrap_or(GrantedRefusal {
            code: tonic::Code::Unavailable,
            message: "too few storage nodes answered for a write quorum".to_string(),
        }));
    }
    // The quorum is still possible: the object is retried, with a retryable reason.
    let retryable = refusals.iter().rev().find(|r| !is_final(r));
    Err(retryable.map(|r| (*r).clone()).unwrap_or(GrantedRefusal {
        code: tonic::Code::Unavailable,
        message: "no storage node answered".to_string(),
    }))
}

/// How a queued object settled, sent back to the `put` that waits for it.
#[derive(Debug, PartialEq, Eq)]
enum Settled {
    Stored,
    Conflict,
    Failed(String),
}

struct Queued {
    name: String,
    bytes: Arc<Vec<u8>>,
    attempts: u32,
    done: SyncSender<Settled>,
}

/// The bounded queue. Dropping the oldest keeps the newest, which is what a reader needs to see
/// where the stream stopped. A dropped object's waiting `put` fails, so it is not declared stored.
#[derive(Default)]
pub struct Buffer {
    items: VecDeque<Queued>,
    bytes: usize,
    max_bytes: usize,
    dropped: u64,
    last_dropped: Option<String>,
    /// Set once the stream has stopped or its grant expired: every later push fails at once (SG36).
    closed: Option<String>,
}

impl Buffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            ..Self::default()
        }
    }

    /// Queues one object, or settles it as failed when the buffer is closed. Both happen under the
    /// same lock as `close`, so a push can never land after the drain has dropped the queue (SG36).
    fn push(&mut self, name: &str, bytes: Vec<u8>, done: SyncSender<Settled>) {
        if let Some(reason) = &self.closed {
            let _ = done.send(Settled::Failed(reason.clone()));
            return;
        }
        self.bytes += bytes.len();
        self.items.push_back(Queued {
            name: name.to_string(),
            bytes: Arc::new(bytes),
            attempts: 0,
            done,
        });
        while self.bytes > self.max_bytes {
            let Some(oldest) = self.items.pop_front() else {
                break;
            };
            self.bytes -= oldest.bytes.len();
            let _ = oldest
                .done
                .send(Settled::Failed("dropped: the queue is full".into()));
            self.record_gap(oldest.name);
        }
    }

    fn record_gap(&mut self, name: String) {
        self.dropped += 1;
        self.last_dropped = Some(name);
    }

    /// The front object's name, bytes and attempts so far.
    fn front(&self) -> Option<(String, Arc<Vec<u8>>, u32)> {
        self.items
            .front()
            .map(|q| (q.name.clone(), Arc::clone(&q.bytes), q.attempts))
    }

    fn count_attempt(&mut self) {
        if let Some(q) = self.items.front_mut() {
            q.attempts += 1;
        }
    }

    /// Removes the front object if it is still `name`, and tells its `put` how it settled. The
    /// drain may have been overtaken by a drop, and must not remove the wrong object.
    fn settle(&mut self, name: &str, outcome: Settled) {
        if self.items.front().is_some_and(|q| q.name == name) {
            if let Some(q) = self.items.pop_front() {
                self.bytes -= q.bytes.len();
                if outcome != Settled::Stored {
                    self.record_gap(q.name.clone());
                }
                let _ = q.done.send(outcome);
            }
        }
    }

    /// Closes the buffer and drops every queued object as a gap (the grant expired, or the lease
    /// ended). Later pushes fail at once, under the same lock (SG36).
    fn drop_all(&mut self, reason: &str) {
        self.closed = Some(reason.to_string());
        while let Some(q) = self.items.pop_front() {
            self.bytes -= q.bytes.len();
            let _ = q.done.send(Settled::Failed(reason.to_string()));
            self.record_gap(q.name);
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

    /// Objects dropped for the bound or given up for good.
    pub fn gaps(&self) -> u64 {
        self.dropped
    }

    pub fn last_gap(&self) -> Option<&str> {
        self.last_dropped.as_deref()
    }
}

/// One object written to the storage nodes. Implemented by the quorum writer below and by test fakes.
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

/// Tries one node gets for one object, the first included.
const COPY_ATTEMPTS: usize = 3;

/// The wait before a further try, times the tries made: a busy node frees a place only once an earlier
/// connection has closed.
const COPY_PAUSE: Duration = Duration::from_millis(200);

/// The longest all further tries for one object may take together. The object is already held by a quorum
/// and the queue waits behind it, so a node that is down must not hold back the lease's other logs.
const COPY_RETRY_WITHIN: Duration = Duration::from_secs(3);

/// Tries again each node whose answer failed after a quorum already held the object: up to `attempts` tries
/// each, and no longer than `within` for all of them. A final refusal, and a node that let its call run out
/// of time, are not tried again. It returns the nodes that still fail, with their last refusal, so that the
/// caller can name them: a copy that is missing is never silent.
async fn retry_missing<F, Fut>(
    answers: &mut [Result<(), GrantedRefusal>],
    attempts: usize,
    pause: Duration,
    within: Duration,
    mut try_once: F,
) -> Vec<(usize, GrantedRefusal)>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<(), GrantedRefusal>>,
{
    let deadline = tokio::time::Instant::now() + within;
    let mut still = Vec::new();
    for (index, answer) in answers.iter_mut().enumerate() {
        let Err(mut last) = answer.clone() else {
            continue;
        };
        for tried in 1..attempts {
            if is_final(&last) || last.code == tonic::Code::DeadlineExceeded {
                break;
            }
            let again = async {
                tokio::time::sleep(pause * u32::try_from(tried).unwrap_or(u32::MAX)).await;
                try_once(index).await
            };
            match tokio::time::timeout_at(deadline, again).await {
                Ok(Ok(())) => {
                    *answer = Ok(());
                    break;
                }
                Ok(Err(refusal)) => last = refusal,
                Err(_) => break,
            }
        }
        if answer.is_err() {
            still.push((index, last));
        }
    }
    still
}

/// Writes one object to every node and returns the quorum's decision (SG31): every node is asked.
pub struct QuorumPutter {
    pub targets: Vec<NodeTarget>,
    pub identity: ClientIdentity,
    pub grant: WriteGrant,
    pub call_timeout: Duration,
}

#[async_trait]
impl Putter for QuorumPutter {
    async fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), GrantedRefusal> {
        let mut answers = Vec::with_capacity(self.targets.len());
        for target in &self.targets {
            answers.push(
                put_granted_one(
                    target,
                    &self.identity,
                    &self.grant,
                    name,
                    bytes,
                    self.call_timeout,
                )
                .await
                .map(|_| ()),
            );
        }
        let decision = decide(&answers, WRITE_QUORUM);
        // A quorum may hold the object while another node failed: that node is tried again, and a
        // copy still missing after that is logged by node, never dropped silently.
        if decision.is_ok() {
            let still = retry_missing(
                &mut answers,
                COPY_ATTEMPTS,
                COPY_PAUSE,
                COPY_RETRY_WITHIN,
                |index| async move {
                    put_granted_one(
                        &self.targets[index],
                        &self.identity,
                        &self.grant,
                        name,
                        bytes,
                        self.call_timeout,
                    )
                    .await
                    .map(|_| ())
                },
            )
            .await;
            for (index, refusal) in still {
                tracing::warn!(
                    node = %self.targets[index].address,
                    code = ?refusal.code,
                    // The node's own words: escaped and cut, since the node is another party.
                    message = ?refusal.message.chars().take(200).collect::<String>(),
                    object = %name,
                    "a storage node still lacks this copy after the quorum held it"
                );
            }
        }
        decision
    }
}

/// The queue the observation writer writes into.
pub struct GrantedStore {
    buffer: Mutex<Buffer>,
    wake: Notify,
    expiry_height: u64,
    finalized: FinalizedHeight,
}

impl GrantedStore {
    /// Starts the drain and returns the store, or `None` when logs are off: the setting is off,
    /// there is no grant, or there are fewer nodes than a write quorum. The grant's expiry is
    /// `expiry_height`, compared with `finalized` at each use: once the finalized height reaches it,
    /// nothing more is sent (SG32). Must run inside a tokio runtime.
    pub fn start<P: Putter + 'static>(
        enabled: bool,
        has_grant: bool,
        node_count: usize,
        max_bytes: usize,
        expiry: Expiry,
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
            expiry_height: expiry.height,
            finalized: expiry.finalized,
        });
        let drain = Arc::clone(&store);
        tokio::spawn(async move { drain.run(&putter, backoff).await });
        Some(store)
    }

    /// Ends the drain: queued objects are dropped as gaps, and every later `put` fails. Called when
    /// the lease ends, so the drain does not outlive its lease (SG34).
    pub fn stop(&self) {
        self.buffer
            .lock()
            .unwrap()
            .drop_all("stopped: the lease ended");
        self.wake.notify_one();
    }

    fn is_stopped(&self) -> bool {
        self.buffer.lock().unwrap().closed.is_some()
    }

    /// The grant's standing now, from the finalized height.
    fn standing(&self) -> Standing {
        match (self.finalized)() {
            Some(height) if height >= self.expiry_height => Standing::Expired,
            Some(_) => Standing::Live,
            None => Standing::Unknown,
        }
    }

    /// Queue state for the Agent's status: queued objects, queued bytes, gaps and the last gap.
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
            if self.is_stopped() {
                return;
            }
            match self.standing() {
                Standing::Expired => {
                    // An expired grant can never pass: nothing more is sent (SG32). The mailbox's
                    // not_after does not decide this; the grant's height does.
                    self.buffer
                        .lock()
                        .unwrap()
                        .drop_all("the write grant has expired");
                    return;
                }
                Standing::Unknown => {
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(backoff.max);
                    continue;
                }
                Standing::Live => {}
            }
            let next = self.buffer.lock().unwrap().front();
            let Some((name, bytes, attempts)) = next else {
                self.wake.notified().await;
                continue;
            };
            self.buffer.lock().unwrap().count_attempt();
            match putter.put_object(&name, &bytes).await {
                Ok(()) => {
                    self.buffer.lock().unwrap().settle(&name, Settled::Stored);
                    wait = backoff.min;
                }
                Err(refusal) if is_final(&refusal) => {
                    let outcome = if refusal.code == tonic::Code::AlreadyExists {
                        Settled::Conflict
                    } else {
                        Settled::Failed(refusal.message)
                    };
                    self.buffer.lock().unwrap().settle(&name, outcome);
                    wait = backoff.min;
                }
                Err(refusal) if attempts + 1 >= MAX_ATTEMPTS => {
                    self.buffer.lock().unwrap().settle(
                        &name,
                        Settled::Failed(format!(
                            "given up after {MAX_ATTEMPTS} attempts: {}",
                            refusal.message
                        )),
                    );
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
    /// Returns `Ok` only once a write quorum holds the object (SG30). It waits on the writer's own
    /// thread, so the workload is never held. A dropped, given-up or stopped object is an error, and
    /// the writer keeps the batch and tries again. `get` answers nothing: the only fork check is the
    /// nodes' `ALREADY_EXISTS`, which `put` reports as `Conflict` (SG33).
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
        if self.standing() != Standing::Live {
            return Err(ChainError::Store(
                "the granted writer is stopped, its grant has expired, or the finalized height is unknown"
                    .into(),
            ));
        }
        let (done, settled) = sync_channel(1);
        // The closed check and the push share one lock, so a put cannot wait on a queue that the
        // drain has already dropped (SG36). The timeout is a second net for a drain that never answers.
        self.buffer.lock().unwrap().push(name, bytes.to_vec(), done);
        self.wake.notify_one();
        match settled.recv_timeout(PUT_WAIT) {
            Ok(Settled::Stored) => Ok(()),
            Ok(Settled::Conflict) => Err(ChainError::Conflict(name.to_string())),
            Ok(Settled::Failed(reason)) => Err(ChainError::Store(reason)),
            Err(RecvTimeoutError::Timeout) => Err(ChainError::Store(
                "the granted writer gave no answer in time".into(),
            )),
            Err(RecvTimeoutError::Disconnected) => {
                Err(ChainError::Store("the granted writer went away".into()))
            }
        }
    }

    fn get(&self, _name: &str) -> Result<Option<Vec<u8>>, ChainError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const LONG: Duration = Duration::from_secs(60);

    // Once a quorum holds the object, a node that failed is tried again, and one that still fails is named.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_copy_that_failed_after_the_quorum_is_tried_again_then_named() {
        let mut answers = vec![
            Ok(()),
            Err(refusal(tonic::Code::Unavailable)),
            Err(refusal(tonic::Code::Unavailable)),
        ];
        let calls = AtomicUsize::new(0);
        // Node 1 answers on its second try; node 2 never does.
        let still = retry_missing(&mut answers, 3, Duration::ZERO, LONG, |index| {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if index == 1 && n >= 1 {
                    Ok(())
                } else {
                    Err(refusal(tonic::Code::Unavailable))
                }
            }
        })
        .await;
        assert!(
            answers[1].is_ok(),
            "node 1 was tried again and held the copy"
        );
        assert_eq!(
            still.len(),
            1,
            "node 2 still fails after 3 tries and is named: {still:?}"
        );
        assert_eq!(still[0].0, 2);
    }

    // A refusal that is final is not tried again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_final_refusal_after_the_quorum_is_not_tried_again() {
        let mut answers = vec![Ok(()), Ok(()), Err(refusal(tonic::Code::PermissionDenied))];
        let calls = AtomicUsize::new(0);
        let still = retry_missing(&mut answers, 3, Duration::ZERO, LONG, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })
        .await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a final refusal is not sent again"
        );
        assert_eq!(still.len(), 1);
    }

    // Nodes that hang hold the queue no longer than the bound, all together, and are still named. One that
    // already let a whole call run out of time is not asked again.
    #[tokio::test(start_paused = true)]
    async fn nodes_that_hang_do_not_hold_the_queue() {
        let mut answers = vec![
            Ok(()),
            Ok(()),
            Err(refusal(tonic::Code::Unavailable)),
            Err(refusal(tonic::Code::Unavailable)),
            Err(refusal(tonic::Code::DeadlineExceeded)),
        ];
        let asked = Mutex::new(Vec::new());
        let start = tokio::time::Instant::now();
        let within = Duration::from_secs(3);
        let still = retry_missing(&mut answers, 3, COPY_PAUSE, within, |index| {
            asked.lock().unwrap().push(index);
            std::future::pending()
        })
        .await;
        assert!(start.elapsed() <= within + Duration::from_millis(10));
        assert_eq!(still.iter().map(|s| s.0).collect::<Vec<_>>(), [2, 3, 4]);
        assert!(!asked.lock().unwrap().contains(&4));
    }

    fn refusal(code: tonic::Code) -> GrantedRefusal {
        GrantedRefusal {
            code,
            message: "refused".into(),
        }
    }

    fn expiry(height: u64, finalized: FinalizedHeight) -> Expiry {
        Expiry { height, finalized }
    }

    /// A finalized height that stays at `height`, as the chain would report it.
    fn finalized_at(height: u64) -> FinalizedHeight {
        Arc::new(move || Some(height))
    }

    fn fast() -> Backoff {
        Backoff {
            min: Duration::from_millis(1),
            max: Duration::from_millis(2),
        }
    }

    /// `put` blocks, so the tests call it off the async runtime, as the writer's own thread does.
    async fn put_async(
        store: &Arc<GrantedStore>,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), ChainError> {
        let store = Arc::clone(store);
        let name = name.to_string();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || store.put(&name, &bytes))
            .await
            .unwrap()
    }

    #[test]
    fn a_quorum_of_accepts_is_a_success_whatever_one_node_said() {
        let final_one = refusal(tonic::Code::AlreadyExists);
        assert!(decide(&[Ok(()), Ok(()), Err(final_one.clone())], 2).is_ok());
        assert!(decide(&[Err(final_one.clone()), Ok(()), Ok(())], 2).is_ok());
    }

    #[test]
    fn a_refusal_is_final_only_when_a_quorum_can_no_longer_be_reached() {
        let final_one = refusal(tonic::Code::AlreadyExists);
        // Two final refusals out of three leave one node: no quorum possible.
        let decided =
            decide(&[Err(final_one.clone()), Err(final_one.clone()), Ok(())], 2).unwrap_err();
        assert_eq!(decided.code, tonic::Code::AlreadyExists);
        // One busy node and two others: not final, the object is retried.
        let busy = decide(
            &[
                Err(refusal(tonic::Code::Unavailable)),
                Err(final_one),
                Ok(()),
            ],
            2,
        )
        .unwrap_err();
        assert!(
            !is_final(&busy),
            "a retryable answer stays retryable while a quorum is possible"
        );
    }

    #[test]
    fn an_object_larger_than_the_bound_is_dropped_and_counted() {
        let mut buffer = Buffer::new(8);
        let (big, dropped) = sync_channel(1);
        buffer.push("big", vec![0; 9], big);
        assert!(buffer.is_empty());
        assert_eq!(buffer.gaps(), 1);
        assert_eq!(buffer.last_gap(), Some("big"));
        assert_eq!(
            dropped.try_recv(),
            Ok(Settled::Failed("dropped: the queue is full".into())),
            "its waiting put is told it was not stored"
        );
    }

    #[test]
    fn settling_an_object_already_dropped_removes_nothing() {
        let mut buffer = Buffer::new(4);
        let (a, _) = sync_channel(1);
        let (b, _) = sync_channel(1);
        buffer.push("a", vec![0; 4], a);
        buffer.push("b", vec![0; 4], b);
        // "a" was dropped for the bound when "b" was queued; its late settle must not remove "b".
        buffer.settle("a", Settled::Stored);
        assert_eq!(buffer.len(), 1);
        assert_eq!(buffer.gaps(), 1);
        assert_eq!(buffer.front().unwrap().0, "b");
    }

    #[test]
    fn only_already_exists_invalid_argument_and_permission_denied_are_final() {
        assert!(is_final(&refusal(tonic::Code::AlreadyExists)));
        assert!(is_final(&refusal(tonic::Code::InvalidArgument)));
        assert!(is_final(&refusal(tonic::Code::PermissionDenied)));
        assert!(!is_final(&refusal(tonic::Code::ResourceExhausted)));
        assert!(!is_final(&refusal(tonic::Code::Unavailable)));
    }

    #[test]
    fn a_full_queue_drops_the_oldest_and_keeps_the_newest_in_order() {
        let mut buffer = Buffer::new(10);
        let (a, _) = sync_channel(1);
        let (b, _) = sync_channel(1);
        let (c, _) = sync_channel(1);
        buffer.push("a", vec![0; 4], a);
        buffer.push("b", vec![0; 4], b);
        buffer.push("c", vec![0; 4], c);
        assert_eq!(buffer.gaps(), 1);
        assert_eq!(buffer.last_gap(), Some("a"));
        assert_eq!(buffer.len(), 2);
        assert!(buffer.bytes() <= 10);
        assert_eq!(buffer.front().unwrap().0, "b");
    }

    #[test]
    fn the_store_is_off_without_the_setting_a_grant_or_a_quorum_of_nodes() {
        struct Never;
        #[async_trait]
        impl Putter for Never {
            async fn put_object(&self, _: &str, _: &[u8]) -> Result<(), GrantedRefusal> {
                unreachable!("off means nothing is sent")
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let b = Backoff::default();
            assert!(GrantedStore::start(
                false,
                true,
                3,
                1024,
                expiry(u64::MAX, finalized_at(1)),
                Never,
                b
            )
            .is_none());
            assert!(GrantedStore::start(
                true,
                false,
                3,
                1024,
                expiry(u64::MAX, finalized_at(1)),
                Never,
                b
            )
            .is_none());
            assert!(GrantedStore::start(
                true,
                true,
                WRITE_QUORUM - 1,
                1024,
                expiry(u64::MAX, finalized_at(1)),
                Never,
                b
            )
            .is_none());
        });
    }

    struct Scripted {
        calls: AtomicUsize,
        refuse_first: usize,
        code: tonic::Code,
        sent: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Putter for Scripted {
        async fn put_object(&self, name: &str, _: &[u8]) -> Result<(), GrantedRefusal> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.refuse_first {
                return Err(refusal(self.code));
            }
            self.sent.lock().unwrap().push(name.to_string());
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_returns_only_once_the_object_is_stored_at_quorum() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: 0,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(u64::MAX, finalized_at(1)),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        put_async(&store, "o/1", b"x").await.unwrap();
        // SG30: by the time put returned, the putter had accepted the object.
        assert_eq!(*putter.sent.lock().unwrap(), vec!["o/1"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_node_is_retried_and_put_waits_for_the_object() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: 3,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(u64::MAX, finalized_at(1)),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        put_async(&store, "o/1", b"x").await.unwrap();
        put_async(&store, "o/2", b"y").await.unwrap();
        assert_eq!(*putter.sent.lock().unwrap(), vec!["o/1", "o/2"]);
        assert_eq!(
            store.snapshot().2,
            0,
            "a refusal that passes later is no gap"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_already_existing_name_is_a_conflict_and_the_queue_moves_on() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: 1,
            code: tonic::Code::AlreadyExists,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(u64::MAX, finalized_at(1)),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        let bad = put_async(&store, "o/bad", b"x").await;
        assert!(
            matches!(bad, Err(ChainError::Conflict(_))),
            "other bytes under the name are a fork"
        );
        put_async(&store, "o/good", b"y").await.unwrap();
        assert_eq!(*putter.sent.lock().unwrap(), vec!["o/good"]);
    }

    /// SG32: one stream whose grant is refused must not hold the queue for ever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_object_is_given_up_after_its_attempts_and_the_next_goes_through() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: MAX_ATTEMPTS as usize,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(u64::MAX, finalized_at(1)),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        let refused = put_async(&store, "o/refused", b"x").await;
        assert!(
            matches!(refused, Err(ChainError::Store(_))),
            "a refused object is not declared stored"
        );
        put_async(&store, "o/next", b"y").await.unwrap();
        assert_eq!(*putter.sent.lock().unwrap(), vec!["o/next"]);
        assert_eq!(store.snapshot().2, 1);
    }

    /// SG34: the drain ends with its lease, and a later put does not queue or send anything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_ends_the_drain_and_fails_later_puts() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: 0,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(u64::MAX, finalized_at(1)),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        put_async(&store, "o/1", b"x").await.unwrap();
        store.stop();
        assert!(put_async(&store, "o/2", b"y").await.is_err());
        let sent = putter.sent.lock().unwrap().len();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            putter.sent.lock().unwrap().len(),
            sent,
            "nothing is sent after the stop"
        );
    }

    /// SG32: an expired grant sends nothing, and its waiting puts fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_expired_grant_sends_nothing() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: 0,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(10, finalized_at(10)),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        assert!(put_async(&store, "o/1", b"x").await.is_err());
        assert!(putter.sent.lock().unwrap().is_empty());
    }

    #[test]
    fn the_queue_drop_fails_the_put_that_waits_for_it() {
        let mut buffer = Buffer::new(4);
        let (first, first_settled) = sync_channel(1);
        buffer.push("a", vec![0; 4], first);
        let (second, _) = sync_channel(1);
        buffer.push("b", vec![0; 4], second);
        assert!(
            matches!(first_settled.recv(), Ok(Settled::Failed(_))),
            "a dropped object is not stored"
        );
    }

    /// SG36: a push after the drain has closed the buffer settles at once, under the same lock.
    #[test]
    fn a_closed_buffer_settles_a_push_at_once() {
        let mut buffer = Buffer::new(16);
        buffer.drop_all("stopped: the lease ended");
        let (done, settled) = sync_channel(1);
        buffer.push("o/1", vec![1, 2, 3], done);
        assert_eq!(
            settled.try_recv().unwrap(),
            Settled::Failed("stopped: the lease ended".into())
        );
        assert!(buffer.is_empty());
    }

    /// SG32: PERMISSION_DENIED is final only at a quorum; one node missing the stream is not.
    #[test]
    fn a_permission_denied_from_a_quorum_is_final_and_from_one_node_is_not() {
        let denied = || GrantedRefusal {
            code: tonic::Code::PermissionDenied,
            message: "not in the grant".into(),
        };
        let ok = Ok(());
        assert!(decide(&[Err(denied()), Err(denied()), ok.clone()], 2).is_err());
        assert!(decide(&[Err(denied()), ok.clone(), ok.clone()], 2).is_ok());
        let unavailable = Err(GrantedRefusal {
            code: tonic::Code::Unavailable,
            message: "busy".into(),
        });
        let reason = decide(&[unavailable.clone(), unavailable], 2).unwrap_err();
        assert_eq!(reason.code, tonic::Code::Unavailable);
    }

    /// SG38: when one node reports a fork and another a permission refusal, the reason is the fork.
    #[test]
    fn a_lost_quorum_reports_a_fork_before_a_permission_refusal() {
        let fork = Err(GrantedRefusal {
            code: tonic::Code::AlreadyExists,
            message: "other bytes".into(),
        });
        let denied = Err(GrantedRefusal {
            code: tonic::Code::PermissionDenied,
            message: "not in the grant".into(),
        });
        let reason = decide(&[denied, fork], 2).unwrap_err();
        assert_eq!(reason.code, tonic::Code::AlreadyExists);
    }

    /// Fewer answers than a quorum, with none final, is a retryable refusal and never a panic.
    #[test]
    fn too_few_answers_is_retryable_without_a_panic() {
        let err = decide(
            &[Err(GrantedRefusal {
                code: tonic::Code::Unavailable,
                message: "busy".into(),
            })],
            2,
        )
        .unwrap_err();
        assert_eq!(err.code, tonic::Code::Unavailable);
    }

    #[test]
    fn get_answers_nothing_here() {
        let store = GrantedStore {
            buffer: Mutex::new(Buffer::new(16)),
            wake: Notify::new(),
            expiry_height: u64::MAX,
            finalized: finalized_at(1),
        };
        assert_eq!(store.get("o/9").unwrap(), None);
    }

    /// The grant's standing is its expiry height against the finalized height, and nothing else. A
    /// part's not_after only sets how long the mailbox keeps it: here the part would still be live
    /// by its clock, yet a grant whose height is reached sends nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_expired_grant_sends_nothing_whatever_the_clock_says() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: 0,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(50, finalized_at(50)),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        assert!(put_async(&store, "o/1", b"x").await.is_err());
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(putter.sent.lock().unwrap().is_empty());
    }

    /// An unreadable finalized height sends nothing now: the object waits, and nothing is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unknown_finalized_height_sends_nothing_and_drops_nothing() {
        let putter = Arc::new(Scripted {
            calls: AtomicUsize::new(0),
            refuse_first: 0,
            code: tonic::Code::Unavailable,
            sent: Mutex::new(Vec::new()),
        });
        let unknown: FinalizedHeight = Arc::new(|| None);
        let store = GrantedStore::start(
            true,
            true,
            3,
            1 << 20,
            expiry(u64::MAX, unknown),
            Arc::clone(&putter),
            fast(),
        )
        .unwrap();
        assert!(put_async(&store, "o/1", b"x").await.is_err());
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(putter.sent.lock().unwrap().is_empty());
        assert_eq!(store.snapshot().2, 0, "an unknown height is not a gap");
    }
}
