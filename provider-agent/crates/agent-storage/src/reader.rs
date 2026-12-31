//! The Agent's reader of a layer from storage nodes (ADR-068 Amendment 1, ADR-077).
//!
//! Each holder of an image's blobs is one [`LayerSource`] (see [`holder_sources`]). The layer
//! fetch tries the sources in order, so a holder that refuses, goes silent or sends bad bytes
//! hands the digest to the next one. What a holder gets is bounded (RD3e b, RH7):
//!
//! - each holder has one share of the image's time for the whole image, not per layer. A read
//!   may use no more than what is left of that share. A holder whose share is spent, or that has
//!   failed [`MAX_HOLDER_FAILURES`] times, is not asked again;
//! - a holder that failed is skipped while another holder that holds the same digest is still
//!   healthy, so it goes last;
//! - before the first leaf, connect, call and retries for a node with no place share one deadline,
//!   shorter than the fetch's stall limit, so a failure is a failure, never a stall;
//! - after the first leaf, each message must arrive within the idle bound, and the read within
//!   what is left of the share;
//! - a message that is empty, has no part, or is a leaf of the wrong shape ends the read.
//!
//! Layers are sealed (ADR-077 Q5). Each leaf is opened here, chunk by chunk, with the object's
//! data key from the sealed delivery (see `object_seal`). A chunk that does not open is a failed
//! read: the partial bytes are dropped by the fetch, and the next holder is tried, as for a bad
//! digest.
//!
//! What this reader does NOT do:
//! - It does not choose the nodes. Their addresses and pinned keys must come from the storage
//!   registry on the finalized chain (or pass its address rules), never from the tenant's index.
//!   The caller that builds the plans (the wiring PR) owns that.
//! - It does not verify the layer's digest. The fetch does, on the opened bytes.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{self, Read};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_core::layer_fetch::{LayerSource, SourceRef, READ_STALL_LIMIT};
use agent_core::object_seal::{ObjectKey, ObjectOpener, LEAF_SIZE, OBJECT_ID_SIZE};
use tonic::transport::Channel;
use tonic::{Code, Status};

use crate::client::{connect, ClientIdentity, NodeTarget};
use crate::merkle::Hash;
use crate::storagev1::get_blob_response::Part;
use crate::storagev1::storage_node_service_client::StorageNodeServiceClient;
use crate::storagev1::{GetBlobRequest, GetBlobResponse, ReadGrant};

/// Connection attempts one read makes before it gives up on a node (RH10).
pub const MAX_CONNECT_ATTEMPTS: u32 = 3;

/// The wait after the n-th failed connect of a read: 300 ms, doubling, capped at 5 s (RH10).
pub fn connect_backoff(failures: u32) -> Duration {
    let base = Duration::from_millis(300);
    let shift = failures.saturating_sub(1).min(8);
    base.saturating_mul(1 << shift).min(Duration::from_secs(5))
}

/// Most time a node may take to connect and answer the call (the handshake).
pub const READ_HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
/// Most time a read may take before its first leaf: connects, call, retries for a node with no
/// place, and the first message. Together these are one deadline.
pub const READ_BEFORE_LEAF_LIMIT: Duration = Duration::from_secs(40);
/// Most time between two messages once the leaves flow.
pub const READ_IDLE_LIMIT: Duration = Duration::from_secs(20);
/// The most time the holders of one image may use in all, together.
pub const IMAGE_READ_BUDGET: Duration = Duration::from_secs(30 * 60);
/// A holder that fails this many reads for an image is not asked again for it (RH7).
pub const MAX_HOLDER_FAILURES: u32 = 3;

// The fetch gives up on a read after READ_STALL_LIMIT without progress. Each bound must fail the
// read before that, so the next holder is tried instead of a stall.
const _: () = assert!(READ_HANDSHAKE_LIMIT.as_secs() <= READ_BEFORE_LEAF_LIMIT.as_secs());
const _: () = assert!(READ_BEFORE_LEAF_LIMIT.as_secs() < READ_STALL_LIMIT.as_secs());
const _: () = assert!(READ_IDLE_LIMIT.as_secs() < READ_STALL_LIMIT.as_secs());

/// The times one holder's reads may take, apart from the image's share.
#[derive(Debug, Clone, Copy)]
pub struct ReadTimeouts {
    pub handshake: Duration,
    pub before_leaf: Duration,
    pub idle: Duration,
}

impl Default for ReadTimeouts {
    fn default() -> Self {
        Self {
            handshake: READ_HANDSHAKE_LIMIT,
            before_leaf: READ_BEFORE_LEAF_LIMIT,
            idle: READ_IDLE_LIMIT,
        }
    }
}

/// Where one layer's blob is, and how to open it: the blob id on the node, the object's data key
/// and id, and its plaintext size (all from the sealed delivery, never from the node).
#[derive(Clone)]
pub struct Locator {
    pub blob: Hash,
    pub key: ObjectKey,
    pub object_id: [u8; OBJECT_ID_SIZE],
    pub size: u64,
}

/// One call's outcome: the reply, or why there is none.
pub type CallResult = Result<Box<dyn Reply>, CallError>;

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

/// How one node is called. The real one is [`node_transport`]; tests script their own.
pub trait Transport: Send + Sync {
    fn get_blob<'a>(&'a self, blob: Hash) -> Pin<Box<dyn Future<Output = CallResult> + Send + 'a>>;

    /// Drops the connection after a failed read, so the next read connects again.
    fn forget(&self);
}

/// Decodes the encoded read grant a layer part carries (ADR-068 Amendment 1).
pub fn decode_read_grant(bytes: &[u8]) -> Result<ReadGrant, String> {
    use prost::Message;
    ReadGrant::decode(bytes).map_err(|_| "the layer part's read grant does not decode".to_string())
}

/// The DER prefix of a PKCS#8 Ed25519 private key (RFC 8410), before the 32-byte seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The client identity of this Agent's storage reads: a self-signed certificate over the
/// Agent's Ed25519 key (the same key the storage node pins from the provider record).
pub fn ed25519_client_identity(seed: &[u8; 32]) -> Result<ClientIdentity, String> {
    let mut pkcs8 = ED25519_PKCS8_PREFIX.to_vec();
    pkcs8.extend_from_slice(seed);
    let key = rcgen::KeyPair::try_from(pkcs8.as_slice())
        .map_err(|_| "the Agent's key does not load for storage reads".to_string())?;
    let cert = rcgen::CertificateParams::new(vec!["agent.local".to_string()])
        .map_err(|_| "the storage client certificate does not build".to_string())?
        .self_signed(&key)
        .map_err(|_| "the storage client certificate does not sign".to_string())?;
    Ok(ClientIdentity {
        certificate: cert.der().clone(),
        key: rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            pkcs8,
        )),
    })
}

/// The sources of one lease's image, from the nodes its part names: one holder per node, each
/// under the same grant and locators. The node keys are the caller's (from the finalized
/// registry), and the addresses are already checked (RH3). Nothing dials until a read is asked;
/// a holder that cannot connect fails its reads and the fetch moves on.
pub fn lease_image_sources(
    nodes: Vec<NodeTarget>,
    identity: &ClientIdentity,
    grant: ReadGrant,
    locators: &HashMap<String, Locator>,
    image_budget: Duration,
    timeouts: ReadTimeouts,
    runtime: tokio::runtime::Handle,
) -> Vec<SourceRef> {
    let plans = nodes
        .into_iter()
        .map(|target| HolderPlan {
            transport: node_transport(
                target,
                ClientIdentity {
                    certificate: identity.certificate.clone(),
                    key: identity.key.clone_key(),
                },
                grant.clone(),
                timeouts.handshake,
            ),
            locators: locators.clone(),
        })
        .collect();
    holder_sources(plans, image_budget, timeouts, runtime)
}

/// The transport to one node, under one grant: one connection, shared by its reads.
pub fn node_transport(
    node: NodeTarget,
    identity: ClientIdentity,
    grant: ReadGrant,
    handshake: Duration,
) -> Box<dyn Transport> {
    Box::new(NodeTransport {
        node,
        identity,
        grant,
        handshake,
        channel: Mutex::new(None),
    })
}

struct NodeTransport {
    node: NodeTarget,
    identity: ClientIdentity,
    grant: ReadGrant,
    handshake: Duration,
    channel: Mutex<Option<StorageNodeServiceClient<Channel>>>,
}

impl Transport for NodeTransport {
    fn get_blob<'a>(&'a self, blob: Hash) -> Pin<Box<dyn Future<Output = CallResult> + Send + 'a>> {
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
                grant: Some(self.grant.clone()),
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

/// One holder of an image: how to call it, and which layers (by digest) it holds.
pub struct HolderPlan {
    pub transport: Box<dyn Transport>,
    pub locators: HashMap<String, Locator>,
}

/// The health of one holder for the whole image.
struct Health {
    remaining: Mutex<Duration>,
    failures: Mutex<u32>,
}

/// The holders of one image, shared by their sources: each one's time and failures (RH7).
struct Group {
    health: Vec<Health>,
    layers: Vec<HashSet<String>>,
}

impl Group {
    fn out(&self, index: usize) -> bool {
        let health = &self.health[index];
        *health.remaining.lock().unwrap() == Duration::ZERO
            || *health.failures.lock().unwrap() >= MAX_HOLDER_FAILURES
    }

    fn failed(&self, index: usize) -> bool {
        *self.health[index].failures.lock().unwrap() > 0
    }

    /// Whether another holder that has not failed holds `digest`, so this one may go last.
    fn another_healthy_holds(&self, index: usize, digest: &str) -> bool {
        (0..self.health.len()).any(|other| {
            other != index
                && !self.failed(other)
                && !self.out(other)
                && self.layers[other].contains(digest)
        })
    }
}

/// A holder's share of the image's budget: the budget split evenly and rounded down, so the shares
/// never add up to more than the budget. No holders is one share of the whole budget.
fn holder_share(image_budget: Duration, holders: usize) -> Duration {
    image_budget / holders.max(1) as u32
}

/// The sources of one image, one per holder, in the order the fetch tries them. Each holder gets
/// `image_budget / holders` of time for the whole image.
/// A holder's share of the image's budget: the budget split evenly and rounded down, so the shares
/// never add up to more than the budget. No holders is one share of the whole budget.
fn holder_share(image_budget: Duration, holders: usize) -> Duration {
    image_budget / holders.max(1) as u32
}

pub fn holder_sources(
    plans: Vec<HolderPlan>,
    image_budget: Duration,
    timeouts: ReadTimeouts,
    runtime: tokio::runtime::Handle,
) -> Vec<SourceRef> {
    let share = holder_share(image_budget, plans.len());
    let group = Arc::new(Group {
        health: plans
            .iter()
            .map(|_| Health {
                remaining: Mutex::new(share),
                failures: Mutex::new(0),
            })
            .collect(),
        layers: plans
            .iter()
            .map(|plan| plan.locators.keys().cloned().collect())
            .collect(),
    });
    plans
        .into_iter()
        .enumerate()
        .map(|(index, plan)| {
            Arc::new(HolderSource {
                inner: Arc::new(Inner {
                    index,
                    locators: plan.locators,
                    timeouts,
                    runtime: runtime.clone(),
                    transport: plan.transport,
                    group: Arc::clone(&group),
                }),
            }) as SourceRef
        })
        .collect()
}

/// One holder of an image, as a layer source.
pub struct HolderSource {
    inner: Arc<Inner>,
}

struct Inner {
    index: usize,
    locators: HashMap<String, Locator>,
    timeouts: ReadTimeouts,
    runtime: tokio::runtime::Handle,
    transport: Box<dyn Transport>,
    group: Arc<Group>,
}

/// The parts of one read, passed from the async task to the fetch's helper thread.
enum ReadPart {
    Leaf(Vec<u8>),
    End,
    Failed(String),
}

impl Inner {
    /// Reads one blob, opens its leaves and sends the object's bytes in order, then `End`. The
    /// time the read used is taken from this holder's share, and a failure counts against it.
    async fn stream_blob(&self, locator: Locator, tx: tokio::sync::mpsc::Sender<ReadPart>) {
        let started = Instant::now();
        let left = *self.group.health[self.index].remaining.lock().unwrap();
        let total = left.min(IMAGE_READ_BUDGET);
        let before = started + self.timeouts.before_leaf.min(total);
        let total_end = started + total;
        let result = self.run(&locator, before, total_end, &tx).await;
        {
            let health = &self.group.health[self.index];
            let mut remaining = health.remaining.lock().unwrap();
            *remaining = remaining.saturating_sub(started.elapsed());
        }
        match result {
            Ok(()) => {
                let _ = tx.send(ReadPart::End).await;
            }
            Err(error) => {
                *self.group.health[self.index].failures.lock().unwrap() += 1;
                self.transport.forget();
                let _ = tx.send(ReadPart::Failed(error)).await;
            }
        }
    }

    async fn run(
        &self,
        locator: &Locator,
        before: Instant,
        total_end: Instant,
        tx: &tokio::sync::mpsc::Sender<ReadPart>,
    ) -> Result<(), String> {
        // The call, with retries until the pre-leaf deadline (one deadline for all of it, RH2).
        let mut attempt: u32 = 0;
        let mut connect_failures: u32 = 0;
        let mut reply = loop {
            attempt += 1;
            let now = Instant::now();
            if now >= before {
                return Err("the node did not answer in time".to_string());
            }
            let bound = before.min(now + self.timeouts.handshake);
            let call = self.transport.get_blob(locator.blob);
            match tokio::time::timeout_at(bound.into(), call).await {
                Err(_) => return Err("the node did not answer in time".to_string()),
                Ok(Ok(reply)) => break reply,
                Ok(Err(CallError::Connect(_))) => {
                    // RH10: a closed or refused connection waits longer each time (300 ms, doubling,
                    // at most 5 s), and a read gives up after MAX_CONNECT_ATTEMPTS, so a closed
                    // address is not knocked on endlessly.
                    connect_failures += 1;
                    if connect_failures >= MAX_CONNECT_ATTEMPTS {
                        return Err("the node could not be reached".to_string());
                    }
                    let wait = connect_backoff(connect_failures);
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
        // bound from the last leaf, never past the read's share.
        let mut opener: Option<ObjectOpener> = None;
        let mut sent: u64 = 0;
        let mut blob_size: Option<u64> = None;
        let mut short_leaf_seen = false;
        let mut last_leaf: Option<Instant> = None;
        let mut emitted: u64 = 0;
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
                    if blob_size.is_some() {
                        return Err("a second header".to_string());
                    }
                    blob_size = Some(header.size_bytes);
                    opener = Some(
                        ObjectOpener::new(
                            locator.key.clone(),
                            locator.object_id,
                            locator.size,
                            header.size_bytes,
                        )
                        .map_err(|_| "the blob's size does not fit the object".to_string())?,
                    );
                }
                Some(Part::Leaf(bytes)) => {
                    let (Some(size), Some(opener)) = (blob_size, opener.as_mut()) else {
                        return Err("a leaf before the header".to_string());
                    };
                    // An empty leaf, a leaf above the leaf size, or any leaf after a short one is
                    // refused. A steady drip of empty messages cannot keep the read alive.
                    if bytes.is_empty() || bytes.len() as u64 > LEAF_SIZE || short_leaf_seen {
                        return Err("a malformed leaf".to_string());
                    }
                    if (bytes.len() as u64) < LEAF_SIZE {
                        short_leaf_seen = true;
                    }
                    sent += bytes.len() as u64;
                    if sent > size {
                        return Err("more bytes than the header said".to_string());
                    }
                    let plain = opener
                        .open_next(&bytes)
                        .map_err(|_| "a sealed chunk does not open".to_string())?;
                    last_leaf = Some(Instant::now());
                    emitted += plain.len() as u64;
                    let all_out = emitted == locator.size;
                    if !plain.is_empty() && tx.send(ReadPart::Leaf(plain)).await.is_err() {
                        return Err("the reader stopped".to_string());
                    }
                    // RH8: once every plaintext byte is out, the rest is padding. The layer's
                    // digest covers the content, so the read ends here and the padding is not
                    // waited for: a holder cannot stall a layer by slowing the padding.
                    if all_out {
                        return Ok(());
                    }
                }
                None => return Err("a message with no part".to_string()),
            }
        }
        match (blob_size, opener) {
            (Some(size), Some(opener)) if size == sent && opener.finished() => Ok(()),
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
        let inner = &self.inner;
        let Some(locator) = inner.locators.get(digest).cloned() else {
            return Ok(None);
        };
        // RH7: a holder whose share is spent, or that failed too often, is not asked again. A
        // holder that failed goes last while another holder that holds the digest is healthy.
        if inner.group.out(inner.index)
            || (inner.group.failed(inner.index)
                && inner.group.another_healthy_holds(inner.index, digest))
        {
            return Ok(None);
        }
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let task = Arc::clone(inner);
        inner.runtime.spawn(async move {
            task.stream_blob(locator, tx).await;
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
    use agent_core::object_seal::{blob_size, seal_object, PLAIN_CHUNK_BYTES};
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

    fn key() -> ObjectKey {
        ObjectKey::from_bytes([0x42; 32])
    }

    fn object_id() -> [u8; OBJECT_ID_SIZE] {
        [0x17; OBJECT_ID_SIZE]
    }

    fn locator(size: u64) -> Locator {
        Locator {
            blob: [9; 32],
            key: key(),
            object_id: object_id(),
            size,
        }
    }

    fn digest() -> String {
        format!("sha256:{}", "ab".repeat(32))
    }

    /// The plaintext of a small object, and its sealed blob as the node holds it.
    fn small_object(plain: &[u8]) -> (Locator, Vec<u8>) {
        let sealed = seal_object(&key(), &object_id(), plain);
        (locator(plain.len() as u64), sealed)
    }

    /// One scripted holder for the digest: its plan, and the share of the image.
    fn plan(calls: Vec<Call>, digest: &str, loc: Locator) -> HolderPlan {
        HolderPlan {
            transport: Box::new(Scripted {
                calls: Mutex::new(calls.into()),
            }),
            locators: HashMap::from([(digest.to_string(), loc)]),
        }
    }

    fn short_timeouts() -> ReadTimeouts {
        ReadTimeouts {
            handshake: Duration::from_millis(300),
            before_leaf: Duration::from_millis(600),
            idle: Duration::from_millis(300),
        }
    }

    /// Sources for one holder with a budget that is its whole share.
    fn one_holder(
        runtime: &tokio::runtime::Runtime,
        plan: HolderPlan,
        budget: Duration,
    ) -> SourceRef {
        holder_sources(
            vec![plan],
            budget,
            short_timeouts(),
            runtime.handle().clone(),
        )
        .pop()
        .unwrap()
    }

    /// Opens the digest on `source` and reads it to the end.
    fn read_all(source: &dyn LayerSource, digest: &str) -> (Vec<u8>, io::Result<usize>) {
        let mut read = source.open(digest).unwrap().unwrap();
        let mut buf = Vec::new();
        let result = read.read_to_end(&mut buf);
        (buf, result)
    }

    #[test]
    fn a_read_returns_every_byte_of_a_short_object() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain = b"five!".to_vec();
        let (loc, sealed) = small_object(&plain);
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(sealed.len() as u64),
                    Msg::Leaf(sealed),
                    Msg::End,
                ])],
                &digest(),
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        let (bytes, result) = read_all(source.as_ref(), &digest());
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, plain);
    }

    #[test]
    fn a_read_joins_a_full_leaf_and_a_short_last_leaf() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain: Vec<u8> = (0..PLAIN_CHUNK_BYTES as usize + 3)
            .map(|i| (i % 7) as u8)
            .collect();
        let sealed = seal_object(&key(), &object_id(), &plain);
        let loc = locator(plain.len() as u64);
        let leaves: Vec<Vec<u8>> = sealed
            .chunks(LEAF_SIZE as usize)
            .map(|c| c.to_vec())
            .collect();
        let mut msgs = vec![Msg::Header(sealed.len() as u64)];
        msgs.extend(leaves.into_iter().map(Msg::Leaf));
        msgs.push(Msg::End);
        let source = one_holder(
            &runtime,
            plan(vec![Call::Reply(msgs)], &digest(), loc),
            IMAGE_READ_BUDGET,
        );
        let (bytes, result) = read_all(source.as_ref(), &digest());
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, plain);
    }

    #[test]
    fn an_empty_leaf_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(4),
                    Msg::Leaf(vec![]),
                    Msg::End,
                ])],
                &digest(),
                locator(1),
            ),
            IMAGE_READ_BUDGET,
        );
        assert!(read_all(source.as_ref(), &digest()).1.is_err());
    }

    #[test]
    fn a_leaf_after_a_short_leaf_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (loc, sealed) = small_object(b"abc");
        let half = sealed.len() / 2;
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(sealed.len() as u64),
                    Msg::Leaf(sealed[..half].to_vec()),
                    Msg::Leaf(sealed[half..].to_vec()),
                    Msg::End,
                ])],
                &digest(),
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        assert!(read_all(source.as_ref(), &digest()).1.is_err());
    }

    #[test]
    fn a_blob_whose_size_does_not_fit_the_object_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (loc, sealed) = small_object(b"abc");
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(sealed.len() as u64 + 16),
                    Msg::Leaf(sealed),
                    Msg::End,
                ])],
                &digest(),
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        assert!(read_all(source.as_ref(), &digest()).1.is_err());
    }

    #[test]
    fn a_chunk_that_does_not_open_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (loc, mut sealed) = small_object(b"abc");
        sealed[0] ^= 1;
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(sealed.len() as u64),
                    Msg::Leaf(sealed),
                    Msg::End,
                ])],
                &digest(),
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        let (bytes, result) = read_all(source.as_ref(), &digest());
        assert!(bytes.is_empty());
        assert!(result.unwrap_err().to_string().contains("does not open"));
    }

    #[test]
    fn a_message_with_no_part_ends_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![Msg::Header(2), Msg::Empty, Msg::End])],
                &digest(),
                locator(1),
            ),
            IMAGE_READ_BUDGET,
        );
        assert!(read_all(source.as_ref(), &digest()).1.is_err());
    }

    #[test]
    fn a_node_that_goes_silent_mid_blob_keeps_its_bytes_and_fails_within_the_idle_bound() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain: Vec<u8> = (0..PLAIN_CHUNK_BYTES as usize + 3)
            .map(|i| i as u8)
            .collect();
        let sealed = seal_object(&key(), &object_id(), &plain);
        let loc = locator(plain.len() as u64);
        let first = sealed[..LEAF_SIZE as usize].to_vec();
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(sealed.len() as u64),
                    Msg::Leaf(first),
                    Msg::Silent,
                ])],
                &digest(),
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        let started = Instant::now();
        let (bytes, result) = read_all(source.as_ref(), &digest());
        assert_eq!(bytes, plain[..PLAIN_CHUNK_BYTES as usize]);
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
        let source = one_holder(
            &runtime,
            plan(vec![Call::Hang], &digest(), locator(1)),
            IMAGE_READ_BUDGET,
        );
        let started = Instant::now();
        let (_, result) = read_all(source.as_ref(), &digest());
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_refused_grant_is_reported_and_not_retried() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Refuse(Status::permission_denied(
                    "the grant is not for this key",
                ))],
                &digest(),
                locator(1),
            ),
            IMAGE_READ_BUDGET,
        );
        let (_, result) = read_all(source.as_ref(), &digest());
        let error = result.unwrap_err().to_string();
        assert!(error.contains("the grant is not for this key"), "{error}");
    }

    #[test]
    fn a_node_with_no_place_then_a_place_serves_the_read() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain = b"hi".to_vec();
        let (loc, sealed) = small_object(&plain);
        let len = sealed.len() as u64;
        let source = holder_sources(
            vec![plan(
                vec![
                    Call::Refuse(Status::resource_exhausted(
                        "the node is serving too many calls",
                    )),
                    Call::Reply(vec![Msg::Header(len), Msg::Leaf(sealed), Msg::End]),
                ],
                &digest(),
                loc,
            )],
            IMAGE_READ_BUDGET,
            ReadTimeouts {
                before_leaf: Duration::from_secs(5),
                ..short_timeouts()
            },
            runtime.handle().clone(),
        )
        .pop()
        .unwrap();
        let (bytes, result) = read_all(source.as_ref(), &digest());
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, plain);
    }

    #[test]
    fn bytes_past_the_header_size_end_the_read() {
        // The header says 2 bytes; the node sends 3. The read ends with an error and the bytes
        // past the header are never handed on as part of the layer.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(2),
                    Msg::Leaf(vec![1, 2, 3]),
                    Msg::End,
                ])],
                &digest(),
                locator(2),
            ),
            IMAGE_READ_BUDGET,
        );
        let (_, result) = read_all(source.as_ref(), &digest());
        assert!(result.is_err());
    }

    /// The digest of `plain` as the layer fetch names it (sha256 of the bytes).
    fn sha_digest(plain: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("sha256:{}", hex::encode(Sha256::digest(plain)))
    }

    #[test]
    fn a_fetch_skips_a_silent_holder_and_the_image_arrives_from_the_next() {
        // RH4, through agent-core's fetch: a holder that stays silent is tried first, a good one
        // second. The layer arrives, the bytes match the digest, and the fetch reports no error.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain = b"layer through the fetch".to_vec();
        let (loc, sealed) = small_object(&plain);
        let name = sha_digest(&plain);
        let silent = one_holder(
            &runtime,
            plan(vec![Call::Hang], &name, loc.clone()),
            IMAGE_READ_BUDGET,
        );
        let good = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(sealed.len() as u64),
                    Msg::Leaf(sealed),
                    Msg::End,
                ])],
                &name,
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        let dir = std::env::temp_dir().join(format!("reader-fetch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fetched = agent_core::layer_fetch::fetch_layer(&name, &[silent, good], &dir, 1 << 20);
        let path = fetched.expect("the good holder must serve the layer");
        assert_eq!(std::fs::read(&path).unwrap(), plain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fetch_skips_a_refusing_holder_and_the_image_arrives_from_the_next() {
        // RH4: a holder that refuses the grant is skipped by the fetch; the next holder serves.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain = b"refused then served".to_vec();
        let (loc, sealed) = small_object(&plain);
        let name = sha_digest(&plain);
        let refusing = one_holder(
            &runtime,
            plan(
                vec![Call::Refuse(Status::permission_denied(
                    "the grant is not for this key",
                ))],
                &name,
                loc.clone(),
            ),
            IMAGE_READ_BUDGET,
        );
        let good = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(sealed.len() as u64),
                    Msg::Leaf(sealed),
                    Msg::End,
                ])],
                &name,
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        let dir = std::env::temp_dir().join(format!("reader-refuse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fetched = agent_core::layer_fetch::fetch_layer(&name, &[refusing, good], &dir, 1 << 20);
        let path = fetched.expect("the good holder must serve the layer");
        assert_eq!(std::fs::read(&path).unwrap(), plain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_silent_holder_fails_and_the_next_holder_serves_the_same_digest() {
        // The fetch tries sources in order and moves on after a failed read (an I/O error). This
        // checks that contract on two holders: the silent one fails, the next one serves.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain = b"four".to_vec();
        let (loc, sealed) = small_object(&plain);
        let len = sealed.len() as u64;
        let silent = one_holder(
            &runtime,
            plan(vec![Call::Hang], &digest(), loc.clone()),
            IMAGE_READ_BUDGET,
        );
        let good = one_holder(
            &runtime,
            plan(
                vec![Call::Reply(vec![
                    Msg::Header(len),
                    Msg::Leaf(sealed),
                    Msg::End,
                ])],
                &digest(),
                loc,
            ),
            IMAGE_READ_BUDGET,
        );
        let (_, first) = read_all(silent.as_ref(), &digest());
        assert!(first.is_err());
        let (bytes, second) = read_all(good.as_ref(), &digest());
        assert!(second.is_ok(), "{second:?}");
        assert_eq!(bytes, plain);
    }

    #[test]
    fn a_lease_image_has_one_holder_per_node_and_the_grant_decodes() {
        use prost::Message;
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let identity = test_identity();
        let grant = ReadGrant::default();
        let bytes = grant.encode_to_vec();
        assert!(decode_read_grant(&bytes).is_ok());
        assert!(decode_read_grant(&[0xff, 0xff, 0xff]).is_err());
        let nodes = vec![
            NodeTarget {
                address: "203.0.113.7:7000".to_string(),
                public_key: [1; 32],
            },
            NodeTarget {
                address: "203.0.113.8:7000".to_string(),
                public_key: [2; 32],
            },
        ];
        let mut locators = HashMap::new();
        locators.insert(digest(), locator(4));
        let sources = lease_image_sources(
            nodes,
            &identity,
            grant,
            &locators,
            IMAGE_READ_BUDGET,
            short_timeouts(),
            runtime.handle().clone(),
        );
        assert_eq!(sources.len(), 2);
    }

    #[test]
    fn a_closed_address_is_knocked_on_a_bounded_number_of_times_with_a_growing_wait() {
        assert_eq!(connect_backoff(1), Duration::from_millis(300));
        assert_eq!(connect_backoff(2), Duration::from_millis(600));
        assert_eq!(connect_backoff(3), Duration::from_millis(1200));
        assert_eq!(connect_backoff(20), Duration::from_secs(5));
    }

    #[test]
    fn padding_that_never_comes_does_not_hold_a_layer() {
        // RH8: all plaintext is three full chunks; the object's fourth leaf is padding that the
        // holder sends only after 3 s. The read ends with the plaintext, well before that.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain: Vec<u8> = vec![9u8; 3 * PLAIN_CHUNK_BYTES as usize];
        let sealed = seal_object(&key(), &object_id(), &plain);
        let loc = locator(plain.len() as u64);
        let chunks: Vec<Vec<u8>> = sealed
            .chunks(LEAF_SIZE as usize)
            .map(|c| c.to_vec())
            .collect();
        assert!(chunks.len() >= 4, "the test needs a padding leaf");
        let mut msgs = vec![Msg::Header(sealed.len() as u64)];
        for chunk in chunks.iter().take(3) {
            msgs.push(Msg::Leaf(chunk.clone()));
        }
        msgs.push(Msg::Slow(Duration::from_secs(3), chunks[3].clone()));
        msgs.push(Msg::End);
        let holder = holder_sources(
            vec![plan(vec![Call::Reply(msgs)], &digest(), loc)],
            IMAGE_READ_BUDGET,
            ReadTimeouts {
                before_leaf: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                ..short_timeouts()
            },
            runtime.handle().clone(),
        )
        .pop()
        .unwrap();
        let started = Instant::now();
        let (bytes, result) = read_all(holder.as_ref(), &digest());
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, plain);
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the read waited for padding: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_drip_holder_is_cut_at_its_share_and_the_next_holder_serves() {
        // RH7: a holder that sends one sealed chunk each 300 ms, with a share of 500 ms. The read
        // ends after the first chunk, and the next holder serves the digest.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain: Vec<u8> = vec![5u8; 3 * PLAIN_CHUNK_BYTES as usize];
        let sealed = seal_object(&key(), &object_id(), &plain);
        let loc = locator(plain.len() as u64);
        let chunks: Vec<Vec<u8>> = sealed
            .chunks(LEAF_SIZE as usize)
            .map(|c| c.to_vec())
            .collect();
        let mut msgs = vec![Msg::Header(sealed.len() as u64)];
        msgs.extend(
            chunks
                .into_iter()
                .map(|c| Msg::Slow(Duration::from_millis(300), c)),
        );
        msgs.push(Msg::End);
        let drip = holder_sources(
            vec![plan(vec![Call::Reply(msgs)], &digest(), loc)],
            Duration::from_millis(500),
            ReadTimeouts {
                before_leaf: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                ..short_timeouts()
            },
            runtime.handle().clone(),
        )
        .pop()
        .unwrap();
        let started = Instant::now();
        let (bytes, result) = read_all(drip.as_ref(), &digest());
        assert!(result.is_err());
        assert_eq!(bytes.len(), PLAIN_CHUNK_BYTES as usize);
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_holder_whose_share_is_spent_is_not_asked_again_for_the_image() {
        // The share (200 ms) is spent by the first layer's read, so the second layer is not asked
        // of this holder at all: the fetch moves on at once.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let other = "sha256:".to_string() + &"cd".repeat(32);
        let mut locators = HashMap::new();
        locators.insert(digest(), locator(1));
        locators.insert(other.clone(), locator(1));
        let source = holder_sources(
            vec![HolderPlan {
                transport: Box::new(Scripted {
                    calls: Mutex::new(vec![Call::Hang].into()),
                }),
                locators,
            }],
            Duration::from_millis(200),
            short_timeouts(),
            runtime.handle().clone(),
        )
        .pop()
        .unwrap();
        let (_, first) = read_all(source.as_ref(), &digest());
        assert!(first.is_err());
        assert!(source.open(&other).unwrap().is_none());
    }

    #[test]
    fn a_holder_that_failed_three_times_is_not_asked_again() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let refuse = || Call::Refuse(Status::permission_denied("no"));
        let source = one_holder(
            &runtime,
            plan(vec![refuse(), refuse(), refuse()], &digest(), locator(1)),
            IMAGE_READ_BUDGET,
        );
        for _ in 0..MAX_HOLDER_FAILURES {
            assert!(read_all(source.as_ref(), &digest()).1.is_err());
        }
        assert!(source.open(&digest()).unwrap().is_none());
    }

    #[test]
    fn a_holder_that_failed_goes_last_while_another_healthy_holder_holds_the_digest() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let plain = b"ok".to_vec();
        let (loc, sealed) = small_object(&plain);
        let len = sealed.len() as u64;
        let sources = holder_sources(
            vec![
                plan(
                    vec![Call::Refuse(Status::permission_denied("no"))],
                    &digest(),
                    loc.clone(),
                ),
                plan(
                    vec![Call::Reply(vec![
                        Msg::Header(len),
                        Msg::Leaf(sealed),
                        Msg::End,
                    ])],
                    &digest(),
                    loc,
                ),
            ],
            IMAGE_READ_BUDGET,
            short_timeouts(),
            runtime.handle().clone(),
        );
        assert!(read_all(sources[0].as_ref(), &digest()).1.is_err());
        // The first holder is skipped now, so the fetch goes on to the second, which serves it.
        assert!(sources[0].open(&digest()).unwrap().is_none());
        let (bytes, result) = read_all(sources[1].as_ref(), &digest());
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(bytes, plain);
    }

    #[test]
    fn a_real_silent_node_fails_within_the_handshake_bound() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = one_holder(
            &runtime,
            HolderPlan {
                transport: node_transport(
                    node_at(silent_node()),
                    test_identity(),
                    ReadGrant::default(),
                    Duration::from_millis(300),
                ),
                locators: HashMap::from([(digest(), locator(1))]),
            },
            IMAGE_READ_BUDGET,
        );
        let started = Instant::now();
        let (_, result) = read_all(source.as_ref(), &digest());
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_digest_this_holder_does_not_hold_is_not_found() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = one_holder(
            &runtime,
            plan(vec![], &digest(), locator(1)),
            IMAGE_READ_BUDGET,
        );
        assert!(source.open("sha256:00").unwrap().is_none());
    }

    #[test]
    fn the_holders_shares_never_add_up_to_more_than_the_image_budget() {
        let budget = Duration::from_millis(10_007);
        for holders in 0..=9 {
            let share = holder_share(budget, holders);
            assert!(
                share * holders.max(1) as u32 <= budget,
                "{holders} holders: their shares exceed the budget"
            );
        }
        assert_eq!(
            holder_share(budget, 0),
            budget,
            "no holders is one share of the whole budget"
        );
    }

    #[test]
    fn the_image_budget_is_shared_by_the_holders_and_the_object_size_fits_its_blob() {
        assert!(blob_size(1) >= 64 << 10);
        let defaults = ReadTimeouts::default();
        assert!(defaults.before_leaf < READ_STALL_LIMIT);
        assert!(defaults.idle < READ_STALL_LIMIT);
        assert!(defaults.handshake <= defaults.before_leaf);
    }

    #[test]
    fn no_holders_means_no_sources_and_no_division_by_zero() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let sources = holder_sources(
            vec![],
            IMAGE_READ_BUDGET,
            short_timeouts(),
            runtime.handle().clone(),
        );
        assert!(sources.is_empty());
    }
}
