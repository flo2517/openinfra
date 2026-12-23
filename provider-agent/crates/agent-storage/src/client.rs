//! The tenant-side writer for the storage protocol (ADR-068 §3 and §6).
//!
//! One blob goes to several nodes, each over TLS 1.3 with the tenant's storage client
//! key. The node's own key is pinned: the caller gives the public key each node must
//! present, as the chain provides in production. A put succeeds once `WRITE_QUORUM`
//! nodes hold the blob; with fewer, the client reports the failure and leaves every copy
//! in place. It never deletes after a failed put (SW1): an accepting node may already hold
//! the blob from an earlier put. The copies that remain are orphans, which storage does not
//! collect yet. Nothing here retries or repairs: repair is a separate operation, as in
//! ADR-068 §6.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tonic::transport::{Channel, Endpoint, Uri};

use crate::merkle::{self, Hash, LEAF_BYTES};
use crate::storagev1::storage_node_service_client::StorageNodeServiceClient;
use crate::storagev1::{
    put_blob_request, put_granted_blob_request, PutBlobHeader, PutBlobRequest,
    PutGrantedBlobHeader, PutGrantedBlobRequest, WriteGrant,
};

/// The longest a single call to a node may take, from connect to answer (OW3). A call
/// that runs past it is refused, and the caller retries with the same bytes.
pub const STORE_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Nodes that must hold a blob for a put to succeed (ADR-068 §6: `w = 2` of `r = 3`).
pub const WRITE_QUORUM: usize = 2;

/// One storage node the tenant writes to: where it is, and the key it must present.
#[derive(Debug, Clone)]
pub struct NodeTarget {
    pub address: String,
    pub public_key: [u8; 32],
}

/// The tenant's storage client identity: a certificate over its storage key and the key.
#[derive(Debug)]
pub struct ClientIdentity {
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

/// What a successful put reports: the blob id, and which nodes hold it and which refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutReport {
    pub blob_id: Hash,
    pub accepted: Vec<String>,
    pub refused: Vec<(String, String)>,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("an empty blob is not stored")]
    Empty,
    #[error("only {accepted} of {total} nodes accepted the blob; {required} are required")]
    TooFewAccepted {
        accepted: usize,
        total: usize,
        required: usize,
    },
}

/// Puts `bytes` to every target in turn. Returns once every target has answered, so the
/// report lists each one. Fails when fewer than `WRITE_QUORUM` nodes accepted it.
pub async fn put_replicated(
    targets: &[NodeTarget],
    identity: &ClientIdentity,
    bytes: &[u8],
) -> Result<PutReport, ClientError> {
    put_replicated_within(targets, identity, bytes, STORE_CALL_TIMEOUT).await
}

/// [`put_replicated`] with the longest a single node call may take given explicitly.
pub async fn put_replicated_within(
    targets: &[NodeTarget],
    identity: &ClientIdentity,
    bytes: &[u8],
    call_timeout: Duration,
) -> Result<PutReport, ClientError> {
    if bytes.is_empty() {
        return Err(ClientError::Empty);
    }
    let leaves: Vec<Hash> = bytes.chunks(LEAF_BYTES).map(merkle::leaf_hash).collect();
    let blob_id = merkle::root(&leaves).ok_or(ClientError::Empty)?;

    let mut accepted = Vec::new();
    let mut refused = Vec::new();
    for target in targets {
        match put_one(target, identity, bytes, blob_id, call_timeout).await {
            Ok(()) => accepted.push(target.address.clone()),
            Err(reason) => refused.push((target.address.clone(), reason)),
        }
    }

    if accepted.len() < WRITE_QUORUM {
        // Never delete after a failed put (SW1): a node that accepted may hold the blob from
        // an earlier put, and a delete would lose it. The copies written here stay as
        // orphans; storage has no collector for them yet.
        return Err(ClientError::TooFewAccepted {
            accepted: accepted.len(),
            total: targets.len(),
            required: WRITE_QUORUM,
        });
    }
    Ok(PutReport {
        blob_id,
        accepted,
        refused,
    })
}

async fn put_one(
    target: &NodeTarget,
    identity: &ClientIdentity,
    bytes: &[u8],
    blob_id: Hash,
    call_timeout: Duration,
) -> Result<(), String> {
    let mut client = connect(target, identity, call_timeout)
        .await
        .map_err(|e| e.to_string())?;
    let mut messages = vec![PutBlobRequest {
        part: Some(put_blob_request::Part::Header(PutBlobHeader {
            blob_id: blob_id.to_vec(),
            size_bytes: bytes.len() as u64,
        })),
    }];
    messages.extend(bytes.chunks(LEAF_BYTES).map(|leaf| PutBlobRequest {
        part: Some(put_blob_request::Part::Data(leaf.to_vec())),
    }));
    tokio::time::timeout(call_timeout, client.put_blob(tokio_stream::iter(messages)))
        .await
        .map_err(|_| "the node did not answer in time".to_string())?
        .map(|_| ())
        .map_err(|status| status.message().to_string())
}

/// The messages of one granted put (ADR-068 Amendment 2): a header with the grant, the name, the
/// blob id and the size, then the bytes in LEAF_BYTES chunks. The blob id is the tree hash of the
/// chunks, as for a put. An empty blob is refused before anything is sent.
pub fn granted_messages(
    grant: &WriteGrant,
    name: &str,
    bytes: &[u8],
) -> Result<(Vec<PutGrantedBlobRequest>, Hash), ClientError> {
    if bytes.is_empty() {
        return Err(ClientError::Empty);
    }
    let leaves: Vec<Hash> = bytes.chunks(LEAF_BYTES).map(merkle::leaf_hash).collect();
    let blob_id = merkle::root(&leaves).ok_or(ClientError::Empty)?;
    let mut messages = vec![PutGrantedBlobRequest {
        part: Some(put_granted_blob_request::Part::Header(
            PutGrantedBlobHeader {
                grant: Some(grant.clone()),
                name: name.to_string(),
                blob_id: blob_id.to_vec(),
                size_bytes: bytes.len() as u64,
            },
        )),
    }];
    messages.extend(bytes.chunks(LEAF_BYTES).map(|leaf| PutGrantedBlobRequest {
        part: Some(put_granted_blob_request::Part::Data(leaf.to_vec())),
    }));
    Ok((messages, blob_id))
}

/// Why one granted put to one node did not succeed: the node's gRPC code, so the caller can
/// tell a final refusal from one that may pass later, and the node's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedRefusal {
    pub code: tonic::Code,
    pub message: String,
}

/// One granted put to one node. Returns the finalized height the node accepted the name at.
pub async fn put_granted_one(
    target: &NodeTarget,
    identity: &ClientIdentity,
    grant: &WriteGrant,
    name: &str,
    bytes: &[u8],
    call_timeout: Duration,
) -> Result<u64, GrantedRefusal> {
    let (messages, _) = granted_messages(grant, name, bytes).map_err(|e| GrantedRefusal {
        code: tonic::Code::InvalidArgument,
        message: e.to_string(),
    })?;
    let unreachable = |message: String| GrantedRefusal {
        code: tonic::Code::Unavailable,
        message,
    };
    let mut client = connect(target, identity, call_timeout)
        .await
        .map_err(|e| unreachable(e.to_string()))?;
    let answer = tokio::time::timeout(
        call_timeout,
        client.put_granted_blob(tokio_stream::iter(messages)),
    )
    .await
    .map_err(|_| GrantedRefusal {
        code: tonic::Code::DeadlineExceeded,
        message: "the node did not answer in time".to_string(),
    })?
    .map_err(|status| GrantedRefusal {
        code: status.code(),
        message: status.message().to_string(),
    })?;
    Ok(answer.into_inner().accepted_height)
}

#[cfg(test)]
mod granted_tests {
    use super::*;

    fn grant() -> WriteGrant {
        WriteGrant {
            body: b"body".to_vec(),
            public_key: b"key".to_vec(),
            signature: b"sig".to_vec(),
        }
    }

    #[test]
    fn a_granted_put_is_a_header_then_the_bytes_under_the_blob_id() {
        let bytes = vec![7u8; LEAF_BYTES + 5];
        let (messages, id) =
            granted_messages(&grant(), "observation/42/stdout/x/y.sealed", &bytes).unwrap();
        assert_eq!(messages.len(), 3, "a header and two chunks");
        let Some(put_granted_blob_request::Part::Header(header)) = &messages[0].part else {
            panic!("the first message is the header");
        };
        assert_eq!(header.name, "observation/42/stdout/x/y.sealed");
        assert_eq!(header.size_bytes, bytes.len() as u64);
        assert_eq!(header.blob_id, id.to_vec());
        assert_eq!(header.grant.as_ref().unwrap().body, b"body".to_vec());
        let leaves: Vec<Hash> = bytes.chunks(LEAF_BYTES).map(merkle::leaf_hash).collect();
        assert_eq!(Some(id), merkle::root(&leaves));
    }

    #[test]
    fn an_empty_granted_put_is_refused_before_anything_is_sent() {
        assert!(matches!(
            granted_messages(&grant(), "observation/42/stdout/x/y.sealed", &[]),
            Err(ClientError::Empty)
        ));
    }
}

/// Accepts the node's certificate only over the pinned key.
#[derive(Debug)]
struct PinnedNode {
    spki_key: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedNode {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, certificate) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| rustls::Error::General("bad certificate".into()))?;
        if certificate.public_key().subject_public_key.data.as_ref() == self.spki_key {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("unexpected node key".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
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

#[derive(Clone)]
struct Connector {
    config: Arc<ClientConfig>,
}

impl tower_service::Service<Uri> for Connector {
    type Response = TokioIo<TlsStream<TcpStream>>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let config = Arc::clone(&self.config);
        Box::pin(async move {
            let address = uri
                .authority()
                .ok_or_else(|| std::io::Error::other("no authority"))?
                .to_string();
            let tcp = TcpStream::connect(address).await?;
            let tls = tokio_rustls::TlsConnector::from(config)
                .connect(
                    ServerName::try_from("node").map_err(std::io::Error::other)?,
                    tcp,
                )
                .await?;
            Ok(TokioIo::new(tls))
        })
    }
}

fn tls_client(
    target: &NodeTarget,
    identity: &ClientIdentity,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = Arc::new(agent_tls::openinfra_crypto_provider());
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedNode {
            spki_key: target.public_key,
            provider,
        }))
        .with_client_auth_cert(vec![identity.certificate.clone()], identity.key.clone_key())?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(config))
}

pub(crate) async fn connect(
    target: &NodeTarget,
    identity: &ClientIdentity,
    call_timeout: Duration,
) -> Result<StorageNodeServiceClient<Channel>, Box<dyn std::error::Error + Send + Sync>> {
    let config = tls_client(target, identity)?;
    let channel = tokio::time::timeout(
        call_timeout,
        Endpoint::from_shared(format!("http://{}", target.address))?
            .connect_with_connector(Connector { config }),
    )
    .await
    .map_err(|_| "the node did not answer in time")??;
    Ok(StorageNodeServiceClient::new(channel).max_decoding_message_size(4 * LEAF_BYTES))
}
