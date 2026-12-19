//! ADR-050 stage 1: RFC 9266 `tls-exporter` channel binding for the join
//! connection.
//!
//! The Agent's composite join signature is bound to the TLS session it is sent
//! on: it covers the 32-byte exporter value of that session (label
//! `EXPORTER-Channel-Binding`, empty context, TLS 1.3), which the Control Plane
//! recomputes from its own side. A challenge signed on one connection is
//! therefore refused on another.
//!
//! tonic 0.12 does not expose the TLS stream of a [`Channel`], so the join
//! connection is made with [`BoundTlsConnector`]: a TLS 1.3 client built from the
//! process-default (ADR-048, Ed25519-only) crypto provider that records the
//! exporter value of every connection it opens in a shared [`BindingCell`].
//! Heartbeats and every other Control Plane call keep using tonic's own TLS.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio_rustls::{
    rustls::{self, pki_types::ServerName},
    TlsConnector,
};
use tonic::transport::Uri;
use tower_service::Service;

/// RFC 9266 exporter label.
pub const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// RFC 9266 exporter output length.
pub const CHANNEL_BINDING_LEN: usize = 32;

/// The exporter value of the most recent connection a [`BoundTlsConnector`]
/// opened. `None` until one is up, or if the exporter could not be derived.
#[derive(Clone, Default, Debug)]
pub struct BindingCell(Arc<Mutex<Option<[u8; CHANNEL_BINDING_LEN]>>>);

impl BindingCell {
    pub fn get(&self) -> Option<[u8; CHANNEL_BINDING_LEN]> {
        *self.0.lock().expect("binding cell poisoned")
    }

    fn set(&self, value: Option<[u8; CHANNEL_BINDING_LEN]>) {
        *self.0.lock().expect("binding cell poisoned") = value;
    }
}

/// Derives the RFC 9266 value from a finished client handshake.
pub fn client_binding(
    connection: &rustls::ClientConnection,
) -> Result<[u8; CHANNEL_BINDING_LEN], rustls::Error> {
    connection.export_keying_material([0u8; CHANNEL_BINDING_LEN], CHANNEL_BINDING_LABEL, None)
}

/// A tower connector that opens TCP, runs a TLS 1.3 client handshake with
/// `config`, and records the connection's exporter value in `cell`.
#[derive(Clone)]
pub struct BoundTlsConnector {
    tls: TlsConnector,
    server_name: ServerName<'static>,
    cell: BindingCell,
}

impl BoundTlsConnector {
    pub fn new(config: Arc<rustls::ClientConfig>, server_name: ServerName<'static>) -> Self {
        Self {
            tls: TlsConnector::from(config),
            server_name,
            cell: BindingCell::default(),
        }
    }

    /// The cell this connector writes each new connection's exporter value to.
    pub fn binding(&self) -> BindingCell {
        self.cell.clone()
    }
}

impl Service<Uri> for BoundTlsConnector {
    type Response = TokioIo<tokio_rustls::client::TlsStream<TcpStream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls = self.tls.clone();
        let server_name = self.server_name.clone();
        let cell = self.cell.clone();
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "endpoint has no host")
            })?;
            let port = uri.port_u16().unwrap_or(443);
            let tcp = TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true)?;
            // A new connection invalidates the previous value first, so a
            // stale one can never be read while this handshake is running.
            cell.set(None);
            let stream = tls.connect(server_name, tcp).await?;
            match client_binding(stream.get_ref().1) {
                Ok(value) => cell.set(Some(value)),
                Err(error) => {
                    tracing::warn!(%error, "could not derive the TLS exporter value; the join will not be channel-bound");
                }
            }
            Ok(TokioIo::new(stream))
        })
    }
}

/// Builds the client configuration for the join connection: TLS 1.3 only, the
/// process-default crypto provider (ADR-048), the Control Plane CA as the only
/// root, `identity` as the client certificate, and HTTP/2 ALPN for gRPC.
pub fn client_config(
    ca_pem: &[u8],
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> anyhow::Result<rustls::ClientConfig> {
    let roots = crate::mtls::load_root_store(ca_pem)?;
    if roots.is_empty() {
        anyhow::bail!("TLS_CA_FILE contains no certificate: refusing to trust nothing");
    }
    let chain = crate::mtls::load_cert_chain(certificate_pem)?;
    let key = crate::mtls::load_private_key(private_key_pem)?;
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    struct TestServer {
        port: u16,
        cert_pem: String,
        /// Each accepted connection's own exporter value, as the server sees it.
        seen: tokio::sync::mpsc::UnboundedReceiver<[u8; CHANNEL_BINDING_LEN]>,
    }

    /// A TLS 1.3 server with an Ed25519 certificate for `cp.local`, which reports
    /// every accepted connection's exporter value (computed from its own side).
    async fn spawn_server() -> TestServer {
        crate::mtls::install_default_crypto_provider();
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let cert = CertificateParams::new(vec!["cp.local".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_pem = cert.pem();
        let config =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(
                    crate::mtls::load_cert_chain(cert_pem.as_bytes()).unwrap(),
                    crate::mtls::load_private_key(key.serialize_pem().as_bytes()).unwrap(),
                )
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut stream = acceptor.accept(tcp).await.unwrap();
                    let value = stream
                        .get_ref()
                        .1
                        .export_keying_material(
                            [0u8; CHANNEL_BINDING_LEN],
                            CHANNEL_BINDING_LABEL,
                            None,
                        )
                        .unwrap();
                    tx.send(value).unwrap();
                    // Hold the connection open until the client is done.
                    let mut buf = [0u8; 1];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        TestServer {
            port,
            cert_pem,
            seen,
        }
    }

    fn connector_for(server: &TestServer) -> BoundTlsConnector {
        let roots = crate::mtls::load_root_store(server.cert_pem.as_bytes()).unwrap();
        let mut config =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        BoundTlsConnector::new(Arc::new(config), "cp.local".try_into().unwrap())
    }

    /// Both ends of one TLS session derive the same 32 bytes (the property the
    /// Control Plane's check relies on); another session derives different bytes.
    #[tokio::test]
    async fn exporter_matches_the_servers_on_the_same_session_only() {
        let mut server = spawn_server().await;
        let mut connector = connector_for(&server);
        let cell = connector.binding();
        let uri: Uri = format!("http://127.0.0.1:{}", server.port).parse().unwrap();

        assert_eq!(cell.get(), None, "no value before any connection");
        let first = connector.call(uri.clone()).await.unwrap();
        let client_first = cell.get().expect("exporter recorded after the handshake");
        let server_first = server.seen.recv().await.unwrap();
        assert_eq!(client_first, server_first);

        let second = connector.call(uri).await.unwrap();
        let client_second = cell.get().unwrap();
        let server_second = server.seen.recv().await.unwrap();
        assert_eq!(client_second, server_second);
        assert_ne!(
            client_first, client_second,
            "two TLS sessions must not share an exporter value"
        );
        drop((first, second));
    }

    /// A server whose certificate the client does not trust fails the
    /// handshake and records no binding.
    #[tokio::test]
    async fn untrusted_server_yields_no_connection_and_no_binding() {
        let server = spawn_server().await;
        let other = spawn_server().await; // a different certificate: not in the roots below
        let mut connector = connector_for(&other);
        let cell = connector.binding();
        let uri: Uri = format!("http://127.0.0.1:{}", server.port).parse().unwrap();
        assert!(connector.call(uri).await.is_err());
        assert_eq!(cell.get(), None);
    }

    /// The join client configuration builder accepts the bootstrap identity the
    /// Agent really uses, and advertises HTTP/2.
    #[test]
    fn client_config_builds_from_the_bootstrap_identity() {
        crate::mtls::install_default_crypto_provider();
        let server_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let ca = CertificateParams::new(vec!["cp.local".to_string()])
            .unwrap()
            .self_signed(&server_key)
            .unwrap();
        let leaf = crate::pki::generate_leaf_keypair().unwrap();
        let leaf_cert = crate::pki::bootstrap_certificate_pem(&leaf).unwrap();
        let config = client_config(
            ca.pem().as_bytes(),
            leaf_cert.as_bytes(),
            leaf.private_key_pem.as_bytes(),
        )
        .unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
        assert!(client_config(
            b"not a pem",
            leaf_cert.as_bytes(),
            leaf.private_key_pem.as_bytes()
        )
        .is_err());
    }
}
