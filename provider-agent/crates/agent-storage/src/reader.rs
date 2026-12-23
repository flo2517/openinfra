//! The Agent's reader of a layer from storage nodes (ADR-068 Amendment 1, ADR-077).
//!
//! One [`HolderSource`] is one storage node that holds some of the tenant's blobs. The layer
//! fetch tries its sources in order, so a node that refuses, goes silent or sends bad bytes
//! hands the digest to the next holder. A read ends by itself within its own bounds (RD3e b):
//!
//! - before the first leaf, every wait (connect, call, retries for a node with no place) is cut
//!   to one deadline, shorter than the fetch's stall limit, so a failure is reported as a
//!   failure (the next holder is tried), never as a stall;
//! - after the first leaf, each message must arrive within the idle bound, and the whole read
//!   within the total bound;
//! - a message that is empty, has no part, or is a leaf of the wrong shape ends the read.
//!
//! The connection to a node is kept and shared by every blob of the image. A read sends its
//! grant in the call. A node with no place for a new reader answers `resource_exhausted`: that is
//! a reason to wait with jitter, within the deadline, not to fail the deploy.
//!
//! What this reader does NOT do:
//! - It does not choose the node. Its address and pinned key must come from the storage registry
//!   on the finalized chain (or pass its address rules), never from the tenant's index: otherwise a
//!   tenant makes the Agent connect where it likes. The caller that builds [`HolderSource`] (the
//!   wiring PR) owns that.
//! - It does not decrypt. Layers are sealed (ADR-077 Q5), so the bytes it passes on are
//!   ciphertext; the opening step (ADR-077, RH6) sits between this reader and the layer fetch.
//!   The fetch always refuses ciphertext, so nothing is used before that step exists.

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Read};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_core::layer_fetch::{LayerSource, READ_STALL_LIMIT};
use tonic::transport::Channel;
use tonic::{Code, Status};

use crate::client::{connect, ClientIdentity, NodeTarget};
use crate::merkle::{Hash, LEAF_BYTES};
use crate::storagev1::get_blob_response::Part;
use crate::storagev1::storage_node_service_client::StorageNodeServiceClient;
use crate::storagev1::{GetBlobRequest, GetBlobResponse, ReadGrant};

/// Most time a node may take to connect and answer the call (the handshake).
pub const READ_HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
/// Most time a read may take before its first leaf: connects, call, retries for a node with no
/// place, and the first message. Together these are one deadline.
pub const READ_BEFORE_LEAF_LIMIT: Duration = Duration::from_secs(40);
/// Most time between two messages once the leaves flow.
pub const READ_IDLE_LIMIT: Duration = Duration::from_secs(20);
/// Most time one whole read may take (RH1: a node that sends small but steady messages cannot
/// hold the helper thread for ever).
pub const READ_TOTAL_LIMIT: Duration = Duration::from_secs(30 * 60);

// The fetch gives up on a read after READ_STALL_LIMIT without progress. Each bound must fail the
// read before that, so the next holder is tried instead of a stall.
const _: () = assert!(READ_HANDSHAKE_LIMIT.as_secs() <= READ_BEFORE_LEAF_LIMIT.as_secs());
const _: () = assert!(READ_BEFORE_LEAF_LIMIT.as_secs() < READ_STALL_LIMIT.as_secs());
const _: () = assert!(READ_IDLE_LIMIT.as_secs() < READ_STALL_LIMIT.as_secs());

/// The times one holder's reads may take. The defaults are the constants above; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct ReadTimeouts {
    pub handshake: Duration,
    pub before_leaf: Duration,
    pub idle: Duration,
    pub total: Duration,
}

impl Default for ReadTimeouts {
    fn default() -> Self {
        Self {
            handshake: READ_HANDSHAKE_LIMIT,
            before_leaf: READ_BEFORE_LEAF_LIMIT,
            idle: READ_IDLE_LIMIT,
            total: READ_TOTAL_LIMIT,
        }
    }
}

impl ReadTimeouts {
    /// RH7: each holder's share of the image's time. The holders are read in turn, so one read may
    /// take its part of the total and no more: a holder that drips cannot use up the time the
    /// others need. The caller gives every holder `total / holders` (the holders' shares add up to
    /// the image's budget).
    pub fn share(self, holders: usize) -> Self {
        let holders = holders.max(1) as u32;
        Self {
            total: self.total / holders,
            ..self
        }
    }
}

/// Why a call did not start a reply.
pub enum CallError {
    /// The connection failed or was closed: retry at once, with a little jitter.
    Connect(String),
    /// The node answered with a status.
    Status(Status),
}

/// The reply to one call: the messages of the blob, one at a time.
pub trait Reply: Send {
    fn next_message(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<GetBlobResponse>, Status>> + Send + '_>>;
}

impl Reply for tonic::Streaming<GetBlobResponse> {
    fn next_message(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<GetBlobResponse>, Status>> + Send + '_>> {
        Box::pin(self.message())
    }
}

/// One call's outcome: the reply, or why there is none.
pub type CallResult = Result<Box<dyn Reply>, CallError>;

/// How one node is called. The real one is [`NodeTransport`]; tests script their own.
pub trait Transport: Send + Sync {
    fn get_blob<'a>(
        &'a self,
        blob: Hash,
        grant: ReadGrant,
    ) -> Pin<Box<dyn Future<Output = CallResult> + Send + 'a>>;

    /// Drops the connection after a failed read, so the next read connects again.
    fn forget(&self);
}

/// One storage node that holds some of the tenant's blobs, read under one grant.
pub struct HolderSource {
    inner: Arc<Inner>,
}

struct Inner {
    blobs: HashMap<String, Hash>,
    timeouts: ReadTimeouts,
    runtime: tokio::runtime::Handle,
    transport: Box<dyn Transport>,
    grant: ReadGrant,
}

/// The parts of one read, passed from the async task to the fetch's helper thread.
enum ReadPart {
    Leaf(Vec<u8>),
    End,
    Failed(String),
}

/// The real transport: one node, one connection shared by its reads.
struct NodeTransport {
    node: NodeTarget,
    identity: ClientIdentity,
    handshake: Duration,
    channel: Mutex<Option<StorageNodeServiceClient<Channel>>>,
}

impl Transport for NodeTransport {
    fn get_blob<'a>(
        &'a self,
        blob: Hash,
        grant: ReadGrant,
    ) -> Pin<Box<dyn Future<Output = CallResult> + Send + 'a>> {
        Box::pin(async move {
            let cached = self.channel.lock().unwrap().clone();
            let mut client = match cached {
                Some(client) => client,
                None => {
                    let client = connect(&self.node, &self.identity, self.handshake)
                        .await
                        .map_err(|error| CallError::Connect(node_text(&error.to_string())))?;
                    *self.channel.lock().unwrap() = Some(client.clone());
                    client
                }
            };
            let request = GetBlobRequest {
                blob_id: blob.to_vec(),
                grant: Some(grant),
            };
            match client.get_blob(request).await {
                Ok(response) => Ok(Box::new(response.into_inner()) as Box<dyn Reply>),
                Err(status) => {
                    if matches!(status.code(), Code::Unavailable | Code::Unknown) {
                        self.forget();
                        return Err(CallError::Connect(node_text(status.message())));
                    }
                    Err(CallError::Status(status))
                }
            }
        })
    }

    fn forget(&self) {
        *self.channel.lock().unwrap() = None;
    }
}

impl HolderSource {
    /// A holder that reads from `node`, with its address and pinned key as given. The caller
    /// must take them from the finalized storage registry (see the module docs).
    pub fn new(
        node: NodeTarget,
        identity: ClientIdentity,
        grant: ReadGrant,
        blobs: HashMap<String, Hash>,
        timeouts: ReadTimeouts,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        let transport = NodeTransport {
            node,
            identity,
            handshake: timeouts.handshake,
            channel: Mutex::new(None),
        };
        Self::with_transport(Box::new(transport), grant, blobs, timeouts, runtime)
    }

    /// A holder over any transport (the tests use a scripted one).
    pub fn with_transport(
        transport: Box<dyn Transport>,
        grant: ReadGrant,
        blobs: HashMap<String, Hash>,
        timeouts: ReadTimeouts,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                blobs,
                timeouts,
                runtime,
                transport,
                grant,
            }),
        }
    }
}

impl Inner {
    /// Reads one blob and sends its leaves in order, then `End`. Any failure is sent as `Failed`
    /// and drops the connection.
    async fn stream_blob(&self, blob: Hash, tx: tokio::sync::mpsc::Sender<ReadPart>) {
        let started = Instant::now();
        let before = started + self.timeouts.before_leaf;
        let total_end = started + self.timeouts.total;
        match self.run(blob, before, total_end, &tx).await {
            Ok(()) => {
                let _ = tx.send(ReadPart::End).await;
            }
            Err(error) => {
                self.transport.forget();
                let _ = tx.send(ReadPart::Failed(error)).await;
            }
        }
    }

    async fn run(
        &self,
        blob: Hash,
        before: Instant,
        total_end: Instant,
        tx: &tokio::sync::mpsc::Sender<ReadPart>,
    ) -> Result<(), String> {
        // The call, with retries until the pre-leaf deadline (one deadline for all of it, RH2).
        let mut attempt: u32 = 0;
        let mut reply = loop {
            attempt += 1;
            let now = Instant::now();
            if now >= before {
                return Err("the node did not answer in time".to_string());
            }
            let bound = before.min(now + self.timeouts.handshake);
            let call = self.transport.get_blob(blob, self.grant.clone());
            match tokio::time::timeout_at(bound.into(), call).await {
                Err(_) => return Err("the node did not answer in time".to_string()),
                Ok(Ok(reply)) => break reply,
                Ok(Err(CallError::Connect(_))) => {
                    // A closed or refused connection: retry at once, with a little jitter.
                    let wait = jitter(attempt).min(Duration::from_millis(300));
                    tokio::time::sleep(wait.min(before.saturating_duration_since(Instant::now())))
                        .await;
                }
                Ok(Err(CallError::Status(status))) => match status.code() {
                    Code::ResourceExhausted | Code::Unavailable => {
                        // No place for a new reader: wait, with jitter, within the deadline.
                        let wait = jitter(attempt);
                        tokio::time::sleep(
                            wait.min(before.saturating_duration_since(Instant::now())),
                        )
                        .await;
                    }
                    _ => {
                        return Err(format!(
                            "the node refused the read: {}",
                            node_text(status.message())
                        ))
                    }
                },
            }
        };

        // The messages. Before the first leaf the pre-leaf deadline applies; after it, the idle
        // bound from the last leaf, never past the total bound.
        let mut size: Option<u64> = None;
        let mut sent: u64 = 0;
        let mut short_leaf_seen = false;
        let mut last_leaf: Option<Instant> = None;
        loop {
            let limit = match last_leaf {
                None => before,
                Some(at) => (at + self.timeouts.idle).min(total_end),
            };
            let message = match tokio::time::timeout_at(limit.into(), reply.next_message()).await {
                Err(_) => {
                    return Err(if last_leaf.is_none() {
                        "the node sent no data in time".to_string()
                    } else {
                        "the node went silent".to_string()
                    })
                }
                Ok(Err(status)) => return Err(node_text(status.message())),
                Ok(Ok(None)) => break,
                Ok(Ok(Some(message))) => message,
            };
            match message.part {
                Some(Part::Header(header)) => {
                    if size.is_some() {
                        return Err("a second header".to_string());
                    }
                    size = Some(header.size_bytes);
                }
                Some(Part::Leaf(bytes)) => {
                    let Some(size) = size else {
                        return Err("a leaf before the header".to_string());
                    };
                    // RH1: an empty leaf, a leaf above the leaf size, or any leaf after a short
                    // one is refused. A steady drip of empty messages cannot keep the read alive.
                    if bytes.is_empty() || bytes.len() > LEAF_BYTES || short_leaf_seen {
                        return Err("a malformed leaf".to_string());
                    }
                    if bytes.len() < LEAF_BYTES {
                        short_leaf_seen = true;
                    }
                    sent += bytes.len() as u64;
                    if sent > size {
                        return Err("more bytes than the header said".to_string());
                    }
                    last_leaf = Some(Instant::now());
                    if tx.send(ReadPart::Leaf(bytes)).await.is_err() {
                        return Err("the reader stopped".to_string());
                    }
                }
                None => return Err("a message with no part".to_string()),
            }
        }
        match size {
            Some(size) if size == sent => Ok(()),
            _ => Err("the blob ended before its size".to_string()),
        }
    }
}

/// Keeps what a node sends in an error short and printable (RH5).
fn node_text(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(120).collect()
}

/// Jitter for a retry: between a half and one and a half times a base that doubles per attempt,
/// so readers that started together do not come back together.
fn jitter(attempt: u32) -> Duration {
    let base_ms = 250u64.saturating_mul(1 << attempt.min(4));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    Duration::from_millis(base_ms / 2 + nanos % base_ms.max(1))
}

/// The bytes of one read, pulled by the fetch's helper thread.
struct NodeRead {
    rx: tokio::sync::mpsc::Receiver<ReadPart>,
    current: Vec<u8>,
    pos: usize,
    done: bool,
}

impl Read for NodeRead {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.current.len() {
                let n = out.len().min(self.current.len() - self.pos);
                out[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            // The fetch's helper thread is not async, so it may wait here.
            match self.rx.blocking_recv() {
                Some(ReadPart::Leaf(bytes)) => {
                    self.current = bytes;
                    self.pos = 0;
                }
                Some(ReadPart::End) => self.done = true,
                Some(ReadPart::Failed(error)) => {
                    self.done = true;
                    return Err(io::Error::other(error));
                }
                None => {
                    self.done = true;
                    return Err(io::Error::other("the read stopped"));
                }
            }
        }
    }
}

impl LayerSource for HolderSource {
    fn open(&self, digest: &str) -> io::Result<Option<Box<dyn Read + Send>>> {
        let Some(blob) = self.inner.blobs.get(digest).copied() else {
            return Ok(None);
        };
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let inner = Arc::clone(&self.inner);
        self.inner.runtime.spawn(async move {
            inner.stream_blob(blob, tx).await;
        });
        Ok(Some(Box::new(NodeRead {
            rx,
            current: Vec::new(),
            pos: 0,
            done: false,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storagev1::get_blob_response::Part as ResponsePart;
    use std::collections::VecDeque;
    use std::net::TcpListener;

    fn node_at(address: String) -> NodeTarget {
        NodeTarget {
            address,
            public_key: [7; 32],
        }
    }

    fn test_identity() -> ClientIdentity {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["agent.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        ClientIdentity {
            certificate: cert.der().clone(),
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
            ),
        }
    }

    /// A node that accepts the TCP connection and never answers the handshake.
    fn silent_node() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
            }
        });
        address
    }

    /// What a scripted node does, in order.
    enum Msg {
        Header(u64),
        Leaf(Vec<u8>),
        Empty,
        End,
        Silent,
        Slow(Duration, Vec<u8>),
    }

    enum Call {
        Reply(Vec<Msg>),
        Refuse(Status),
        Hang,
    }

    struct Scripted {
        calls: Mutex<VecDeque<Call>>,
    }

    struct ScriptedReply(VecDeque<Msg>);

    impl Reply for ScriptedReply {
        fn next_message(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Option<GetBlobResponse>, Status>> + Send + '_>>
        {
            let msg = self.0.pop_front().unwrap_or(Msg::End);
            Box::pin(async move {
                match msg {
                    Msg::Header(size) => Ok(Some(GetBlobResponse {
                        part: Some(ResponsePart::Header(crate::storagev1::GetBlobHeader {
                            size_bytes: size,
                            leaf_hashes: Vec::new(),
                        })),
                    })),
                    Msg::Leaf(bytes) => Ok(Some(GetBlobResponse {
                        part: Some(ResponsePart::Leaf(bytes)),
                    })),
                    Msg::Empty => Ok(Some(GetBlobResponse { part: None })),
                    Msg::End => Ok(None),
                    Msg::Silent => std::future::pending().await,
                    Msg::Slow(wait, bytes) => {
                        tokio::time::sleep(wait).await;
                        Ok(Some(GetBlobResponse {
                            part: Some(ResponsePart::Leaf(bytes)),
                        }))
                    }
                }
            })
        }
    }

    impl Transport for Scripted {
        fn get_blob<'a>(
            &'a self,
            _blob: Hash,
            _grant: ReadGrant,
        ) -> Pin<Box<dyn Future<Output = CallResult> + Send + 'a>> {
            let call = self.calls.lock().unwrap().pop_front();
            Box::pin(async move {
                match call {
                    Some(Call::Reply(msgs)) => {
                        Ok(Box::new(ScriptedReply(msgs.into())) as Box<dyn Reply>)
                    }
                    Some(Call::Refuse(status)) => Err(CallError::Status(status)),
                    Some(Call::Hang) => std::future::pending().await,
                    None => Err(CallError::Connect("no script left".to_string())),
                }
            })
        }

        fn forget(&self) {}
    }

    fn scripted_holder(
        runtime: &tokio::runtime::Runtime,
        calls: Vec<Call>,
        timeouts: ReadTimeouts,
    ) -> HolderSource {
        HolderSource::with_transport(
            Box::new(Scripted {
                calls: Mutex::new(calls.into()),
            }),
            ReadGrant::default(),
            HashMap::from([(digest(), [9; 32])]),
            timeouts,
            runtime.handle().clone(),
        )
    }

    fn short_timeouts() -> ReadTimeouts {
        ReadTimeouts {
            handshake: Duration::from_millis(300),
            before_leaf: Duration::from_millis(600),
            idle: Duration::from_millis(300),
            total: Duration::from_secs(5),
        }
    }

    fn digest() -> String {
        format!("sha256:{}", "ab".repeat(32))
    }

    /// Opens the digest on `source` and reads it to the end.
    fn read_all(source: &HolderSource) -> (Vec<u8>, io::Result<usize>) {
        let mut read = source.open(&digest()).unwrap().unwrap();
        let mut buf = Vec::new();
        let result = read.read_to_end(&mut buf);
        (buf, result)
    }

    #[test]
    fn a_read_returns_every_byte_of_a_short_blob() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(5),
                Msg::Leaf(vec![1, 2, 3, 4, 5]),
                Msg::End,
            ])],
            short_timeouts(),
        );
        let (bytes, result) = read_all(&source);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_read_joins_full_leaves_and_a_short_last_leaf() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let full = vec![7u8; LEAF_BYTES];
        let source = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(LEAF_BYTES as u64 + 3),
                Msg::Leaf(full.clone()),
                Msg::Leaf(vec![1, 2, 3]),
                Msg::End,
            ])],
            short_timeouts(),
        );
        let (bytes, result) = read_all(&source);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes.len(), LEAF_BYTES + 3);
        assert_eq!(&bytes[..LEAF_BYTES], &full[..]);
        assert_eq!(&bytes[LEAF_BYTES..], &[1, 2, 3]);
    }

    #[test]
    fn an_empty_leaf_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(4),
                Msg::Leaf(vec![]),
                Msg::End,
            ])],
            short_timeouts(),
        );
        assert!(read_all(&source).1.is_err());
    }

    #[test]
    fn a_leaf_after_a_short_leaf_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(4),
                Msg::Leaf(vec![1, 2]),
                Msg::Leaf(vec![3, 4]),
                Msg::End,
            ])],
            short_timeouts(),
        );
        assert!(read_all(&source).1.is_err());
    }

    #[test]
    fn bytes_past_the_header_end_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(2),
                Msg::Leaf(vec![1, 2, 3]),
                Msg::End,
            ])],
            short_timeouts(),
        );
        assert!(read_all(&source).1.is_err());
    }

    #[test]
    fn a_message_with_no_part_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![Msg::Header(2), Msg::Empty, Msg::End])],
            short_timeouts(),
        );
        assert!(read_all(&source).1.is_err());
    }

    #[test]
    fn a_node_that_goes_silent_mid_blob_fails_within_the_idle_bound_keeping_the_bytes() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(10),
                Msg::Leaf(vec![1, 2]),
                Msg::Silent,
            ])],
            short_timeouts(),
        );
        let started = Instant::now();
        let (bytes, result) = read_all(&source);
        assert_eq!(bytes, vec![1, 2]);
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_node_that_never_answers_fails_within_the_pre_leaf_deadline() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(&runtime, vec![Call::Hang], short_timeouts());
        let started = Instant::now();
        let (_, result) = read_all(&source);
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_refused_grant_is_reported_once_and_not_retried() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![Call::Refuse(Status::permission_denied(
                "the grant is not for this key",
            ))],
            short_timeouts(),
        );
        let (_, result) = read_all(&source);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("the grant is not for this key"), "{error}");
    }

    #[test]
    fn a_node_with_no_place_then_a_place_serves_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(
            &runtime,
            vec![
                Call::Refuse(Status::resource_exhausted(
                    "the node is serving too many calls",
                )),
                Call::Reply(vec![Msg::Header(2), Msg::Leaf(vec![8, 9]), Msg::End]),
            ],
            ReadTimeouts {
                before_leaf: Duration::from_secs(5),
                ..short_timeouts()
            },
        );
        let (bytes, result) = read_all(&source);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, vec![8, 9]);
    }

    #[test]
    fn a_silent_holder_fails_and_the_next_holder_serves_the_same_digest() {
        // The fetch tries sources in order and moves on after a failed read (an I/O error). This
        // checks that contract on two holders: the silent one fails, the next one serves.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let silent = scripted_holder(&runtime, vec![Call::Hang], short_timeouts());
        let good = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(3),
                Msg::Leaf(vec![4, 5, 6]),
                Msg::End,
            ])],
            short_timeouts(),
        );
        let (_, first) = read_all(&silent);
        assert!(first.is_err());
        let (bytes, second) = read_all(&good);
        assert!(second.is_ok(), "{second:?}");
        assert_eq!(bytes, vec![4, 5, 6]);
    }

    #[test]
    fn a_real_silent_node_fails_within_the_handshake_bound() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = HolderSource::new(
            node_at(silent_node()),
            test_identity(),
            ReadGrant::default(),
            HashMap::from([(digest(), [9; 32])]),
            short_timeouts(),
            runtime.handle().clone(),
        );
        let started = Instant::now();
        let (_, result) = read_all(&source);
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_drip_holder_is_cut_at_its_share_and_the_next_holder_serves() {
        // RH7: three full leaves, each 300 ms apart, from a holder whose share is 500 ms. The
        // read ends after the first leaf, not after the image's whole time, and the next holder
        // serves the digest.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let full = |byte: u8| vec![byte; LEAF_BYTES];
        let drip = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(3 * LEAF_BYTES as u64),
                Msg::Slow(Duration::from_millis(300), full(1)),
                Msg::Slow(Duration::from_millis(300), full(2)),
                Msg::Slow(Duration::from_millis(300), full(3)),
                Msg::End,
            ])],
            ReadTimeouts {
                before_leaf: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                total: Duration::from_millis(500),
                ..short_timeouts()
            },
        );
        let started = Instant::now();
        let (bytes, result) = read_all(&drip);
        assert!(result.is_err());
        assert!(bytes.len() < 3 * LEAF_BYTES);
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{:?}",
            started.elapsed()
        );
        let good = scripted_holder(
            &runtime,
            vec![Call::Reply(vec![
                Msg::Header(3),
                Msg::Leaf(vec![4, 5, 6]),
                Msg::End,
            ])],
            short_timeouts(),
        );
        let (bytes, result) = read_all(&good);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, vec![4, 5, 6]);
    }

    #[test]
    fn the_holders_shares_add_up_to_the_image_budget() {
        let budget = ReadTimeouts::default().total;
        let share = ReadTimeouts::default().share(3).total;
        assert!(share * 3 <= budget);
        assert_eq!(ReadTimeouts::default().share(0).total, budget);
    }

    #[test]
    fn a_digest_this_holder_does_not_hold_is_not_found() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = scripted_holder(&runtime, vec![], short_timeouts());
        assert!(source.open("sha256:00").unwrap().is_none());
    }

    #[test]
    fn the_default_read_bounds_fit_under_the_fetch_stall_limit() {
        let defaults = ReadTimeouts::default();
        assert!(defaults.before_leaf < READ_STALL_LIMIT);
        assert!(defaults.idle < READ_STALL_LIMIT);
        assert!(defaults.handshake <= defaults.before_leaf);
    }
}
