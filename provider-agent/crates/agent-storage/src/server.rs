//! The listener and its TLS policy (ADR-068 §3): TLS 1.3 with the repository's
//! crypto provider (X25519MLKEM768 or X25519, Ed25519 signatures only,
//! ADR-048). The node presents a self-signed certificate over its identity key,
//! which the client compares with the finalized provider registry. A client
//! must present a certificate over a listed tenant key. No certificate
//! authority and no Control Plane take part.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;

use crate::merkle::LEAF_BYTES;
use crate::service::Service;
use crate::storagev1::storage_node_service_server::StorageNodeServiceServer;
use crate::store::TenantKey;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_HANDSHAKES: usize = 64;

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
            Some(key) if self.keys.contains(&key) => Ok(ClientCertVerified::assertion()),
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

/// The node's TLS configuration: a certificate over `identity_pkcs8` (the
/// PKCS#8 DER of the Agent's Ed25519 identity key), and `tenants` as the only
/// client keys.
pub fn tls_config(
    identity_pkcs8: &[u8],
    tenants: HashSet<TenantKey>,
) -> anyhow::Result<ServerConfig> {
    let pkcs8 = PrivatePkcs8KeyDer::from(identity_pkcs8.to_vec());
    let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_ED25519)?;
    let certificate = rcgen::CertificateParams::new(vec!["openinfra-storage-node".to_string()])?
        .self_signed(&key)?;

    let provider = Arc::new(agent_tls::openinfra_crypto_provider());
    let verifier = Arc::new(ListedTenants {
        keys: tenants,
        provider: Arc::clone(&provider),
    });
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![certificate.der().clone()], PrivateKeyDer::Pkcs8(pkcs8))?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Handshakes run on their own tasks, so that a slow peer holds nobody up. A
/// failed one is logged and dropped: an error in the stream would end the
/// server.
fn incoming(
    listener: TcpListener,
    acceptor: TlsAcceptor,
) -> ReceiverStream<Result<TlsStream<TcpStream>, std::io::Error>> {
    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    let pending = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    tokio::spawn(async move {
        loop {
            let Ok(slot) = Arc::clone(&pending).acquire_owned().await else {
                return;
            };
            let stream = tokio::select! {
                _ = sender.closed() => return,
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        tracing::warn!(%error, "storage listener accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let acceptor = acceptor.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                let outcome = handshake.await;
                drop(slot);
                match outcome {
                    Ok(Ok(tls)) => {
                        let _ = sender.send(Ok(tls)).await;
                    }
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
    let service = StorageNodeServiceServer::new(service)
        // A data message holds at most one leaf, plus its framing.
        .max_decoding_message_size(LEAF_BYTES + 1024)
        // A leaf, or the header with every leaf hash of the largest blob.
        .max_encoding_message_size(2 * LEAF_BYTES);
    tonic::transport::Server::builder()
        .concurrency_limit_per_connection(32)
        .add_service(service)
        .serve_with_incoming(incoming(listener, TlsAcceptor::from(Arc::new(config))))
        .await
}
