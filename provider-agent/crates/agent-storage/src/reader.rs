//! The Agent's reader of a layer from storage nodes (ADR-068 Amendment 1, ADR-077).
//!
//! One [`HolderSource`] is one storage node that holds the tenant's blobs. The layer fetch
//! tries its sources in order, so a node that fails (refused, silent, or sending bad bytes)
//! hands the digest to the next holder. Every read is bounded by its own timeouts, which are
//! shorter than the fetch's stall limit (RD3e): a silent node fails here, and its helper thread
//! ends by itself.
//!
//! The connection to a node is kept and shared by every blob of the image. A read sends its
//! grant in the call, right after the connection is up. A node that has no place for a new
//! reader answers `resource_exhausted`: that is a reason to wait with jitter and try again
//! within a budget, not to fail the deploy.

use std::collections::HashMap;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_core::layer_fetch::{LayerSource, READ_STALL_LIMIT};
use tonic::transport::Channel;
use tonic::Code;

use crate::client::{connect, ClientIdentity, NodeTarget};
use crate::merkle::Hash;
use crate::storagev1::get_blob_response::Part;
use crate::storagev1::storage_node_service_client::StorageNodeServiceClient;
use crate::storagev1::{GetBlobRequest, ReadGrant};

/// Most time one read may spend waiting for a node to answer before its first byte: the connect,
/// the handshake and the call.
pub const READ_HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
/// Most time a read may wait between two messages of a blob (RD3e). It is below the fetch's
/// stall limit, so a silent node fails the read before the fetch gives up on it.
pub const READ_IDLE_LIMIT: Duration = Duration::from_secs(20);
/// Most time one read may spend waiting for a node that has no place for it.
pub const NO_PLACE_BUDGET: Duration = Duration::from_secs(20);

// The idle bound must be below the fetch's stall limit, or a silent node would be abandoned
// (counted as stuck) instead of failing over.
const _: () = assert!(READ_IDLE_LIMIT.as_secs() < READ_STALL_LIMIT.as_secs());

/// The times one holder's reads may take. The defaults are the constants above; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct ReadTimeouts {
    pub handshake: Duration,
    pub idle: Duration,
    pub no_place: Duration,
}

impl Default for ReadTimeouts {
    fn default() -> Self {
        Self {
            handshake: READ_HANDSHAKE_LIMIT,
            idle: READ_IDLE_LIMIT,
            no_place: NO_PLACE_BUDGET,
        }
    }
}

/// One storage node that holds some of the tenant's blobs, read under one grant.
pub struct HolderSource {
    inner: Arc<Inner>,
}

struct Inner {
    node: NodeTarget,
    identity: ClientIdentity,
    grant: ReadGrant,
    /// The layers this source may hold: the OCI digest of each layer, and its blob id.
    blobs: HashMap<String, Hash>,
    timeouts: ReadTimeouts,
    runtime: tokio::runtime::Handle,
    /// One connection for every read through this holder (the image's blobs share it).
    channel: Mutex<Option<StorageNodeServiceClient<Channel>>>,
}

enum ReadPart {
    Leaf(Vec<u8>),
    End,
    Failed(String),
}

impl HolderSource {
    pub fn new(
        node: NodeTarget,
        identity: ClientIdentity,
        grant: ReadGrant,
        blobs: HashMap<String, Hash>,
        timeouts: ReadTimeouts,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                node,
                identity,
                grant,
                blobs,
                timeouts,
                runtime,
                channel: Mutex::new(None),
            }),
        }
    }
}

impl Inner {
    /// The shared connection, made on first use. A failed call drops it, so the next read
    /// connects again.
    async fn client(&self) -> Result<StorageNodeServiceClient<Channel>, String> {
        if let Some(client) = self.channel.lock().unwrap().as_ref() {
            return Ok(client.clone());
        }
        let client = tokio::time::timeout(
            self.timeouts.handshake,
            connect(&self.node, &self.identity, self.timeouts.handshake),
        )
        .await
        .map_err(|_| "the node did not answer in time".to_string())?
        .map_err(|error| error.to_string())?;
        *self.channel.lock().unwrap() = Some(client.clone());
        Ok(client)
    }

    fn forget_connection(&self) {
        *self.channel.lock().unwrap() = None;
    }

    /// Reads one blob and sends its leaves in order, then `End`. The first message of the call
    /// must arrive within the handshake bound, and each later message within the idle bound. A
    /// node with no place is retried with jitter until the budget is spent.
    async fn stream_blob(&self, blob: Hash, tx: tokio::sync::mpsc::Sender<ReadPart>) {
        let started = Instant::now();
        let mut attempt: u32 = 0;
        let mut stream = loop {
            attempt += 1;
            let mut client = match self.client().await {
                Ok(client) => client,
                Err(error) => {
                    self.forget_connection();
                    if started.elapsed() > self.timeouts.no_place {
                        let _ = tx.send(ReadPart::Failed(error)).await;
                        return;
                    }
                    tokio::time::sleep(jitter(attempt)).await;
                    continue;
                }
            };
            let request = GetBlobRequest {
                blob_id: blob.to_vec(),
                grant: Some(self.grant.clone()),
            };
            let call =
                tokio::time::timeout(self.timeouts.handshake, client.get_blob(request)).await;
            match call {
                Err(_) => {
                    self.forget_connection();
                    let _ = tx
                        .send(ReadPart::Failed(
                            "the node did not answer in time".to_string(),
                        ))
                        .await;
                    return;
                }
                Ok(Ok(response)) => break response.into_inner(),
                Ok(Err(status)) => match status.code() {
                    Code::ResourceExhausted if started.elapsed() <= self.timeouts.no_place => {
                        // No place for a new reader: wait, with jitter, and try again.
                        tokio::time::sleep(jitter(attempt)).await;
                    }
                    Code::Unavailable | Code::Unknown
                        if started.elapsed() <= self.timeouts.no_place =>
                    {
                        // The connection went away: connect again at once, with a little jitter.
                        self.forget_connection();
                        tokio::time::sleep(jitter(attempt).min(Duration::from_millis(300))).await;
                    }
                    _ => {
                        let _ = tx
                            .send(ReadPart::Failed(format!(
                                "the node refused the read: {}",
                                status.message()
                            )))
                            .await;
                        return;
                    }
                },
            }
        };
        let mut size: Option<u64> = None;
        let mut sent: u64 = 0;
        loop {
            match tokio::time::timeout(self.timeouts.idle, stream.message()).await {
                Err(_) => {
                    let _ = tx
                        .send(ReadPart::Failed("the node went silent".to_string()))
                        .await;
                    return;
                }
                Ok(Err(status)) => {
                    let _ = tx
                        .send(ReadPart::Failed(status.message().to_string()))
                        .await;
                    return;
                }
                Ok(Ok(None)) => break,
                Ok(Ok(Some(response))) => match response.part {
                    Some(Part::Header(header)) => {
                        if size.is_some() {
                            let _ = tx
                                .send(ReadPart::Failed("a second header".to_string()))
                                .await;
                            return;
                        }
                        size = Some(header.size_bytes);
                    }
                    Some(Part::Leaf(bytes)) => {
                        let Some(size) = size else {
                            let _ = tx
                                .send(ReadPart::Failed("a leaf before the header".to_string()))
                                .await;
                            return;
                        };
                        sent += bytes.len() as u64;
                        if sent > size {
                            let _ = tx
                                .send(ReadPart::Failed(
                                    "more bytes than the header said".to_string(),
                                ))
                                .await;
                            return;
                        }
                        // The reader dropped its end (the fetch left): stop reading.
                        if tx.send(ReadPart::Leaf(bytes)).await.is_err() {
                            return;
                        }
                    }
                    None => {}
                },
            }
        }
        match size {
            Some(size) if size == sent => {
                let _ = tx.send(ReadPart::End).await;
            }
            _ => {
                let _ = tx
                    .send(ReadPart::Failed(
                        "the blob ended before its size".to_string(),
                    ))
                    .await;
            }
        }
    }
}

/// Jitter for a retry: between a half and one and a half times `base`, so readers that started
/// together do not come back together (a fixed period lost every retry in one test run).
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
    use std::net::TcpListener;

    fn node_at(address: String) -> NodeTarget {
        NodeTarget {
            address,
            public_key: [7; 32],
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

    #[test]
    fn a_silent_holder_fails_within_its_bound() {
        // A node that never answers the handshake: the read must end by itself, well before the
        // fetch's stall limit, with an error. The layer fetch takes that error as a failure of
        // this source, so it moves on to the next holder.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let blob: Hash = [9; 32];
        let digest = "sha256:".to_string() + &"ab".repeat(32);
        let timeouts = ReadTimeouts {
            handshake: Duration::from_millis(300),
            idle: Duration::from_millis(300),
            no_place: Duration::from_millis(300),
        };
        let source = HolderSource::new(
            node_at(silent_node()),
            test_identity(),
            ReadGrant::default(),
            HashMap::from([(digest.clone(), blob)]),
            timeouts,
            runtime.handle().clone(),
        );
        let started = Instant::now();
        let mut read = source.open(&digest).unwrap().unwrap();
        let mut buf = Vec::new();
        let error = read.read_to_end(&mut buf).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(buf.is_empty());
        assert!(error.to_string().contains("in time"), "{error}");
    }

    #[test]
    fn a_digest_this_holder_does_not_hold_is_not_found() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let source = HolderSource::new(
            node_at("127.0.0.1:1".to_string()),
            test_identity(),
            ReadGrant::default(),
            HashMap::new(),
            ReadTimeouts::default(),
            runtime.handle().clone(),
        );
        assert!(source.open("sha256:00").unwrap().is_none());
    }

    #[test]
    fn the_idle_bound_is_below_the_fetch_stall_limit() {
        assert!(READ_IDLE_LIMIT < READ_STALL_LIMIT);
        assert!(READ_HANDSHAKE_LIMIT < READ_STALL_LIMIT);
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
}
