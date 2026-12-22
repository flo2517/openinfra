//! The listener and its TLS policy (ADR-068 §3): TLS 1.3 with the repository's
//! crypto provider (X25519MLKEM768 or X25519, Ed25519 signatures only,
//! ADR-048). The node presents a self-signed certificate over its identity key,
//! which the client compares with the finalized provider registry. A client
//! must present a certificate over a listed tenant key. No certificate
//! authority and no Control Plane take part.
//!
//! The node shares its process, and so its file descriptors, with the rest of
//! the Agent: pending handshakes and live connections are bounded, in total and
//! per source (IPv6 sources by /64) or tenant.
//!
//! A node that accepts read grants (ADR-068 Amendment 1) also lets in a key it
//! does not know, since the reader is named in the grant and not in the node's
//! configuration. Such connections have their own, smaller bounds, and one that
//! shows no grant that verifies is closed.

use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use agent_core::identity::Ed25519IdentityManager;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;

use crate::limit::{PerKey, Place};
use crate::merkle::LEAF_BYTES;
use crate::service::Service;
use crate::storagev1::storage_node_service_server::StorageNodeServiceServer;
use crate::store::TenantKey;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_HANDSHAKES: usize = 64;
const MAX_PENDING_PER_SOURCE: usize = 8;
const MAX_CONNECTIONS: usize = 128;
/// Live connections of one tenant key.
pub const MAX_CONNECTIONS_PER_TENANT: usize = 8;
/// Live connections of all the keys that are no tenant, of one of them, and
/// from one source.
pub const MAX_READER_CONNECTIONS: usize = 16;
pub const MAX_CONNECTIONS_PER_READER: usize = 2;
const MAX_READER_CONNECTIONS_PER_SOURCE: usize = 4;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
/// A connection is asked to close at this age; a client opens another.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(60 * 60);
/// The DER that precedes the key in an Ed25519 SubjectPublicKeyInfo.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The Ed25519 public key of a certificate, or `None` if it has another kind.
pub(crate) fn ed25519_key(der: &[u8]) -> Option<[u8; 32]> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).ok()?;
    let spki = certificate.public_key();
    if spki.algorithm.algorithm != x509_parser::oid_registry::OID_SIG_ED25519 {
        return None;
    }
    <[u8; 32]>::try_from(spki.subject_public_key.data.as_ref()).ok()
}

#[derive(Debug)]
struct ListedTenants {
    keys: HashSet<TenantKey>,
    /// Whether a key that is not listed may connect, to read under a grant.
    readers: bool,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for ListedTenants {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    // Only the key counts: the certificate is self-signed, so its names and
    // dates assert nothing. The handshake signature below proves possession.
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        match ed25519_key(end_entity.as_ref()) {
            Some(key) if self.readers || self.keys.contains(&key) => {
                Ok(ClientCertVerified::assertion())
            }
            _ => Err(rustls::Error::General(
                "the client certificate is not over a listed tenant key".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not served".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Verified against the very key `ed25519_key` reads, the one the node
        // identifies the tenant by.
        let key = ed25519_key(cert.as_ref())
            .filter(|_| dss.scheme == SignatureScheme::ED25519)
            .ok_or_else(|| rustls::Error::General("an Ed25519 signature is required".into()))?;
        let spki = [ED25519_SPKI_PREFIX.as_slice(), &key].concat();
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The Agent's identity key as the node's TLS key. It signs where it lives:
/// the TLS stack never holds the private key.
#[derive(Clone)]
struct NodeKey {
    identity: Arc<Ed25519IdentityManager>,
    public: [u8; 32],
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeKey")
    }
}

impl rcgen::RemoteKeyPair for NodeKey {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.identity.sign_tls(message).to_vec())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

impl SigningKey for NodeKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl Signer for NodeKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.identity.sign_tls(message).to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// The node's TLS configuration: a certificate over the Agent's `identity`
/// key, whose public half is `public_key`, and `tenants` as the only client
/// keys. With `readers`, any Ed25519 key gets through, to read under a grant.
pub fn tls_config(
    identity: Arc<Ed25519IdentityManager>,
    public_key: [u8; 32],
    tenants: HashSet<TenantKey>,
    readers: bool,
) -> anyhow::Result<ServerConfig> {
    let key = NodeKey {
        identity,
        public: public_key,
    };
    let certificate = rcgen::CertificateParams::new(vec!["openinfra-storage-node".to_string()])?
        .self_signed(&rcgen::KeyPair::from_remote(Box::new(key.clone()))?)?;
    let certified = CertifiedKey::new(vec![certificate.der().clone()], Arc::new(key));

    let provider = Arc::new(agent_tls::openinfra_crypto_provider());
    let verifier = Arc::new(ListedTenants {
        keys: tenants,
        readers,
        provider: Arc::clone(&provider),
    });
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// What the pending-handshake limit counts by: an IPv4 address, or the /64 of
/// an IPv6 one, which a single host usually holds whole.
fn source_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

/// What a call is told about its connection.
#[derive(Debug, Clone)]
pub(crate) struct Peer {
    /// The Ed25519 key of the client certificate.
    pub(crate) key: [u8; 32],
    /// Set once a reader has shown a grant that verifies.
    granted: Arc<AtomicBool>,
}

impl Peer {
    pub(crate) fn granted(&self) {
        self.granted.store(true, Ordering::Relaxed);
    }
}

/// The places a connection holds.
enum Holding {
    Tenant {
        _place: Place<TenantKey>,
    },
    Reader {
        _all: OwnedSemaphorePermit,
        _key: Place<[u8; 32]>,
        _source: Place<IpAddr>,
    },
}

/// An accepted connection, holding its places until it is closed.
struct Connection {
    stream: TlsStream<TcpStream>,
    peer: Peer,
    /// When a reader that has shown no grant is closed.
    deadline: Option<Pin<Box<Sleep>>>,
    _total: OwnedSemaphorePermit,
    _holding: Holding,
}

impl Connected for Connection {
    type ConnectInfo = Peer;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.peer.clone()
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.peer.granted.load(Ordering::Relaxed) {
            self.deadline = None;
        }
        // Polled here so that a silent connection is woken when its time is up.
        if let Some(deadline) = self.deadline.as_mut() {
            if deadline.as_mut().poll(context).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no read grant was presented",
                )));
            }
        }
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// The places of the live connections.
struct Places {
    total: Arc<Semaphore>,
    listed: HashSet<TenantKey>,
    tenants: Arc<PerKey<TenantKey>>,
    readers: Arc<Semaphore>,
    of_reader: Arc<PerKey<[u8; 32]>>,
    of_source: Arc<PerKey<IpAddr>>,
    reader_grace: Duration,
}

impl Places {
    fn admit(&self, stream: TlsStream<TcpStream>, source: IpAddr) -> Option<Connection> {
        let key = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| ed25519_key(certs.first()?.as_ref()))?;
        let total = Arc::clone(&self.total).try_acquire_owned().ok()?;
        let (holding, deadline) = if self.listed.contains(&key) {
            let holding = Holding::Tenant {
                _place: self.tenants.take(key)?,
            };
            (holding, None)
        } else {
            let holding = Holding::Reader {
                _all: Arc::clone(&self.readers).try_acquire_owned().ok()?,
                _key: self.of_reader.take(key)?,
                _source: self.of_source.take(source)?,
            };
            (
                holding,
                Some(Box::pin(tokio::time::sleep(self.reader_grace))),
            )
        };
        Some(Connection {
            peer: Peer {
                key,
                granted: Arc::default(),
            },
            deadline,
            _total: total,
            _holding: holding,
            stream,
        })
    }
}

/// Handshakes run on their own tasks, so that a slow peer holds nobody up. A
/// failed one is logged and dropped: an error in the stream would end the
/// server.
fn incoming(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    listed: HashSet<TenantKey>,
    reader_grace: Duration,
) -> ReceiverStream<Result<Connection, io::Error>> {
    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    let pending = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    let sources: Arc<PerKey<IpAddr>> = PerKey::new(MAX_PENDING_PER_SOURCE);
    let places = Arc::new(Places {
        total: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        listed,
        tenants: PerKey::new(MAX_CONNECTIONS_PER_TENANT),
        readers: Arc::new(Semaphore::new(MAX_READER_CONNECTIONS)),
        of_reader: PerKey::new(MAX_CONNECTIONS_PER_READER),
        of_source: PerKey::new(MAX_READER_CONNECTIONS_PER_SOURCE),
        reader_grace,
    });
    tokio::spawn(async move {
        loop {
            let Ok(slot) = Arc::clone(&pending).acquire_owned().await else {
                return;
            };
            let (stream, peer) = tokio::select! {
                _ = sender.closed() => return,
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "storage listener accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let Some(source) = sources.take(source_of(peer.ip())) else {
                continue;
            };
            let acceptor = acceptor.clone();
            let sender = sender.clone();
            let places = Arc::clone(&places);
            tokio::spawn(async move {
                let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                let outcome = handshake.await;
                drop((slot, source));
                match outcome {
                    Ok(Ok(tls)) => match places.admit(tls, source_of(peer.ip())) {
                        Some(connection) => {
                            let _ = sender.send(Ok(connection)).await;
                        }
                        None => tracing::debug!("storage connection over the limit"),
                    },
                    Ok(Err(error)) => tracing::debug!(%error, "storage handshake refused"),
                    Err(_) => tracing::debug!("storage handshake timed out"),
                }
            });
        }
    });
    ReceiverStream::new(receiver)
}

/// Serves the storage protocol on `listener` until the server fails.
pub async fn serve(
    listener: TcpListener,
    config: ServerConfig,
    service: Service,
) -> Result<(), tonic::transport::Error> {
    let listed = service.tenants();
    let reader_grace = service.timeouts().reader_grace;
    let service = StorageNodeServiceServer::new(service)
        // A data message holds at most one leaf, plus its framing.
        .max_decoding_message_size(LEAF_BYTES + 1024)
        // A leaf, or the header with every leaf hash of the largest blob.
        .max_encoding_message_size(2 * LEAF_BYTES);
    tonic::transport::Server::builder()
        .concurrency_limit_per_connection(32)
        .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
        .max_connection_age(MAX_CONNECTION_AGE)
        .add_service(service)
        .serve_with_incoming(incoming(
            listener,
            TlsAcceptor::from(Arc::new(config)),
            listed,
            reader_grace,
        ))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_an_ipv4_address_or_an_ipv6_network() {
        let source = |a: &str| source_of(a.parse().unwrap());
        assert_eq!(
            source("2001:db8:1:2:aaaa::1"),
            source("2001:db8:1:2:ffff::2")
        );
        assert_ne!(source("2001:db8:1:2::1"), source("2001:db8:1:3::1"));
        assert_ne!(source("192.0.2.1"), source("192.0.2.2"));
        // IPv4 carried in IPv6 is not one /64 for everybody.
        assert_eq!(source("::ffff:192.0.2.1"), source("192.0.2.1"));
        assert_ne!(source("::ffff:192.0.2.1"), source("::ffff:192.0.2.2"));
    }
}
