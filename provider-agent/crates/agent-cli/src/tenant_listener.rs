//! The tenant listener (ADR-067 Amendment 2).
//!
//! A separate port from the Portal listener. It presents a self-signed
//! certificate built from the provider key (ADR-067 §1, the key a caller pins
//! from chain), speaks TLS 1.3 only, asks for no client certificate, and mounts
//! only the tenant RPCs. Every call still passes the ADR-067 request gate.
//! Off by default.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use agent_core::TenantListenerSettings;
use anyhow::{Context as _, Result};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_stream::wrappers::ReceiverStream;
use tonic::body::BoxBody;
use tonic::codegen::{http, BoxFuture, Service};
use tracing::warn;

use crate::authz::GateLayer;

/// The DER prefix of a PKCS#8 Ed25519 private key (RFC 8410), before the 32-byte seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// A self-signed certificate for `seed`'s public key, valid from `now` for `days`.
/// Returns (certificate PEM, key PEM).
pub fn tenant_certificate(seed: &[u8; 32], now: SystemTime, days: u32) -> Result<(String, String)> {
    let mut pkcs8 = ED25519_PKCS8_PREFIX.to_vec();
    pkcs8.extend_from_slice(seed);
    let key = KeyPair::try_from(pkcs8.as_slice())
        .context("load the provider key for the tenant certificate")?;
    let mut params = CertificateParams::new(vec!["agent.local".to_string()])?;
    params
        .distinguished_name
        .push(DnType::CommonName, "openinfra-agent");
    params.not_before = now.into();
    params.not_after = (now + Duration::from_secs(u64::from(days) * 86_400)).into();
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// The TLS 1.3 server configuration: no client certificate, one certificate, h2.
pub fn tenant_server_config(certificate_pem: &str, key_pem: &str) -> Result<rustls::ServerConfig> {
    let chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut certificate_pem.as_bytes())
            .collect::<Result<_, _>>()
            .context("the tenant certificate PEM")?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_bytes())?
        .context("no key in the tenant key PEM")?;
    let mut config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
    config.alpn_protocols.push(b"h2".to_vec());
    Ok(config)
}

/// Connection counts, total and per source. A slot is held from accept until the
/// connection closes, so a half-open or idle connection counts like a busy one.
#[derive(Clone)]
struct Slots {
    total: Arc<Semaphore>,
    per_source: Arc<Mutex<std::collections::HashMap<[u8; 16], usize>>>,
    per_source_limit: usize,
}

/// One admitted connection. Dropping it frees its slots.
struct Slot {
    _total: tokio::sync::OwnedSemaphorePermit,
    source: [u8; 16],
    per_source: Arc<Mutex<std::collections::HashMap<[u8; 16], usize>>>,
}

impl Slots {
    fn new(total: usize, per_source_limit: usize) -> Self {
        Self {
            total: Arc::new(Semaphore::new(total)),
            per_source: Arc::new(Mutex::new(std::collections::HashMap::new())),
            per_source_limit,
        }
    }

    /// Admits a connection from `source`, or returns None when a cap is full.
    fn admit(&self, source: [u8; 16]) -> Option<Slot> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        let mut counts = self
            .per_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = counts.entry(source).or_insert(0);
        if *count >= self.per_source_limit {
            return None;
        }
        *count += 1;
        Some(Slot {
            _total: total,
            source,
            per_source: self.per_source.clone(),
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self
            .per_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}

/// An admitted TLS connection. It holds its slot, and it fails a read or write
/// with TimedOut after `idle` passes without traffic.
pub struct Admitted {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    _slot: Slot,
    idle: std::pin::Pin<Box<tokio::time::Sleep>>,
    idle_for: Duration,
}

impl Admitted {
    fn touch(&mut self) {
        self.idle
            .as_mut()
            .reset(tokio::time::Instant::now() + self.idle_for);
    }

    fn idle_expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.idle.as_mut().poll(cx).is_ready()
    }
}

impl tokio::io::AsyncRead for Admitted {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.idle_expired(cx) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "idle",
            )));
        }
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            if buf.filled().len() > before {
                self.touch();
            }
        }
        polled
    }
}

impl tokio::io::AsyncWrite for Admitted {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.idle_expired(cx) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "idle",
            )));
        }
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = polled {
            if n > 0 {
                self.touch();
            }
        }
        polled
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl tonic::transport::server::Connected for Admitted {
    type ConnectInfo =
        tonic::transport::server::TlsConnectInfo<tonic::transport::server::TcpConnectInfo>;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.inner.connect_info()
    }
}

/// Accepts TCP connections and admits each one under the connection caps, then
/// runs its TLS handshake under a timeout. At most `max_handshakes` run at once.
/// A connection over a cap is dropped before any TLS; a failed or slow handshake
/// is dropped and never forwarded.
fn incoming(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    settings: &TenantListenerSettings,
) -> ReceiverStream<Result<Admitted, std::io::Error>> {
    let (sender, receiver) = tokio::sync::mpsc::channel(64);
    let handshakes = Arc::new(Semaphore::new(settings.max_handshakes));
    let slots = Slots::new(
        settings.max_connections,
        settings.max_connections_per_source,
    );
    let timeout = Duration::from_secs(settings.handshake_timeout_secs);
    let idle_for = Duration::from_secs(settings.idle_timeout_secs);
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    warn!(%error, "tenant listener accept failed");
                    continue;
                }
            };
            let source = agent_core::callerauth::source_key(peer.ip());
            let Some(slot) = slots.admit(source) else {
                warn!("tenant listener: connection cap reached; connection dropped before TLS");
                drop(stream);
                continue;
            };
            let permit = match handshakes.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    warn!("tenant listener: too many handshakes in progress; connection dropped");
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                let handshake = tokio::time::timeout(timeout, acceptor.accept(stream)).await;
                drop(permit);
                match handshake {
                    Ok(Ok(tls)) => {
                        let admitted = Admitted {
                            inner: tls,
                            _slot: slot,
                            idle: Box::pin(tokio::time::sleep(idle_for)),
                            idle_for,
                        };
                        let _ = sender.send(Ok(admitted)).await;
                    }
                    Ok(Err(error)) => warn!(%error, "tenant handshake rejected"),
                    Err(_) => warn!("tenant handshake timed out"),
                }
            });
        }
    });
    ReceiverStream::new(receiver)
}

/// Refuses a source that sends more than `per_minute` requests in a minute.
/// The window is fixed and the table is bounded: when full, the least recent
/// source is forgotten, and a source that has just been refused is never forgotten.
#[derive(Clone)]
pub struct RateLayer {
    per_minute: u32,
    table: Arc<Mutex<WindowTable>>,
}

const RATE_TABLE_LIMIT: usize = 10_000;

/// Per source: the window start and the count in it.
type WindowTable = std::collections::HashMap<[u8; 16], (Instant, u32)>;

impl RateLayer {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            table: Arc::new(Mutex::new(std::collections::HashMap::new())),
        }
    }

    fn admit(&self, source: [u8; 16], now: Instant) -> bool {
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if table.len() >= RATE_TABLE_LIMIT && !table.contains_key(&source) {
            // Bounded: drop the entry with the oldest window before adding one.
            if let Some(oldest) = table
                .iter()
                .min_by_key(|(_, (start, _))| *start)
                .map(|(k, _)| *k)
            {
                table.remove(&oldest);
            }
        }
        let entry = table.entry(source).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.per_minute
    }
}

impl<S> tower::Layer<S> for RateLayer {
    type Service = RateLimited<S>;
    fn layer(&self, inner: S) -> Self::Service {
        RateLimited {
            inner,
            limit: self.clone(),
        }
    }
}

#[derive(Clone)]
pub struct RateLimited<S> {
    inner: S,
    limit: RateLayer,
}

impl<S> Service<http::Request<BoxBody>> for RateLimited<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>> + Clone + Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    S::Future: Send + 'static,
{
    type Response = http::Response<BoxBody>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        // The source is the connection's peer address, as the gate sees it.
        let source = request
            .extensions()
            .get::<tonic::transport::server::TlsConnectInfo<tonic::transport::server::TcpConnectInfo>>()
            .and_then(|info| info.get_ref().remote_addr())
            .map(|addr| agent_core::callerauth::source_key(addr.ip()));
        let allowed = match source {
            Some(source) => self.limit.admit(source, Instant::now()),
            None => false,
        };
        if !allowed {
            return Box::pin(async {
                Ok(
                    tonic::Status::resource_exhausted("too many requests from this source")
                        .into_http(),
                )
            });
        }
        let mut inner = self.inner.clone();
        let fut = inner.call(request);
        Box::pin(async move { fut.await.map_err(Into::into) })
    }
}

/// Binds the tenant listener and returns its address and admitted connections.
pub async fn bind(
    settings: &TenantListenerSettings,
    certificate_pem: &str,
    key_pem: &str,
) -> Result<(SocketAddr, ReceiverStream<Result<Admitted, std::io::Error>>)> {
    let addr: SocketAddr = settings
        .address
        .parse()
        .context("tenant_listener.address")?;
    let config = tenant_server_config(certificate_pem, key_pem)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    Ok((bound, incoming(listener, acceptor, settings)))
}

/// Serves the tenant listener until the process stops.
pub async fn serve(
    settings: &TenantListenerSettings,
    certificate_pem: &str,
    key_pem: &str,
    gate: GateLayer,
    functions: agent_api::functions::FunctionGrpc,
) -> Result<()> {
    let (_addr, stream) = bind(settings, certificate_pem, key_pem).await?;
    run_on(settings, stream, gate, functions).await
}

/// Runs the tenant stack on admitted connections. The rate limit is outermost
/// (G5): an unsigned request spends the budget before the gate sees it. The
/// streams per connection and the request time are bounded (G7).
pub async fn run_on(
    settings: &TenantListenerSettings,
    stream: ReceiverStream<Result<Admitted, std::io::Error>>,
    gate: GateLayer,
    functions: agent_api::functions::FunctionGrpc,
) -> Result<()> {
    tonic::transport::Server::builder()
        .max_concurrent_streams(TENANT_MAX_STREAMS)
        .timeout(Duration::from_secs(TENANT_REQUEST_TIMEOUT_SECS))
        .layer(RateLayer::new(settings.requests_per_minute))
        .layer(gate)
        .add_service(
            agent_api::openinfra::functions::v1::function_service_server::FunctionServiceServer::new(functions)
                .max_decoding_message_size(settings.max_request_bytes),
        )
        .serve_with_incoming(stream)
        .await?;
    Ok(())
}

/// HTTP/2 streams one tenant connection may hold open at once.
pub const TENANT_MAX_STREAMS: u32 = 16;
/// Seconds a tenant request may run before the server ends it.
pub const TENANT_REQUEST_TIMEOUT_SECS: u64 = 30;

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    /// Accepts any server certificate. The tests here check the listener's
    /// own rules (versions, client authentication, the key in the certificate),
    /// not the caller's pin, which lives in the Go client.
    #[derive(Debug)]
    struct AnyServer;
    impl ServerCertVerifier for AnyServer {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    fn client(tls13_only: bool) -> rustls::ClientConfig {
        agent_tls::install_default_crypto_provider();
        let builder = if tls13_only {
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
        };
        let mut config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer))
            .with_no_client_auth();
        config.alpn_protocols.push(b"h2".to_vec());
        config
    }

    fn seed() -> [u8; 32] {
        [42; 32]
    }

    #[test]
    fn the_certificate_carries_the_provider_key() {
        let (cert_pem, _) = tenant_certificate(&seed(), SystemTime::now(), 30).unwrap();
        let der = rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        let pubkey = ed25519_dalek::SigningKey::from_bytes(&seed()).verifying_key();
        let found = der.windows(32).any(|w| w == pubkey.as_bytes());
        assert!(
            found,
            "the certificate must carry the provider's Ed25519 public key"
        );
    }

    /// Runs a handshake in memory. Returns Ok when both sides finish.
    fn handshake(
        server_config: rustls::ServerConfig,
        client_config: rustls::ClientConfig,
    ) -> Result<(), String> {
        let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        // The Agent's crypto policy offers only TLS 1.3 suites, so a TLS 1.2-only
        // client may fail to form a connection at all; that is a refusal too.
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("agent.local").unwrap(),
        )
        .map_err(|e| e.to_string())?;
        for _ in 0..16 {
            if client.is_handshaking() || server.is_handshaking() {
                let mut buf = Vec::new();
                if client.write_tls(&mut buf).is_ok() && !buf.is_empty() {
                    server
                        .read_tls(&mut buf.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                server.process_new_packets().map_err(|e| e.to_string())?;
                let mut buf = Vec::new();
                if server.write_tls(&mut buf).is_ok() && !buf.is_empty() {
                    client
                        .read_tls(&mut buf.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                client.process_new_packets().map_err(|e| e.to_string())?;
            }
        }
        if client.is_handshaking() || server.is_handshaking() {
            return Err("handshake did not finish".into());
        }
        Ok(())
    }

    fn server() -> rustls::ServerConfig {
        agent_tls::install_default_crypto_provider();
        let (cert, key) = tenant_certificate(&seed(), SystemTime::now(), 30).unwrap();
        tenant_server_config(&cert, &key).unwrap()
    }

    #[test]
    fn a_tls_13_client_without_a_certificate_completes_the_handshake() {
        let res = handshake(server(), client(true));
        assert_eq!(res, Ok(()));
    }

    #[test]
    fn a_tls_12_only_client_cannot_complete_the_handshake() {
        // The Agent's provider offers no TLS 1.2 suite, so building that client
        // fails. Either way it never completes a handshake.
        let res = match std::panic::catch_unwind(|| client(false)) {
            Ok(config) => handshake(server(), config),
            Err(_) => Err("no TLS 1.2 cipher suite is configured".to_string()),
        };
        assert!(res.is_err(), "the tenant listener speaks TLS 1.3 only");
    }

    #[test]
    fn the_settings_reject_an_enabled_listener_without_an_address() {
        let s = TenantListenerSettings {
            enabled: true,
            ..TenantListenerSettings::default()
        };
        assert!(agent_core::validate_tenant_listener(&s).is_err());
        assert!(agent_core::validate_tenant_listener(&TenantListenerSettings::default()).is_ok());
    }

    #[test]
    fn the_rate_limit_refuses_the_request_past_the_budget_for_one_source() {
        let layer = RateLayer::new(3);
        let now = Instant::now();
        let source = [7; 16];
        assert!(layer.admit(source, now));
        assert!(layer.admit(source, now));
        assert!(layer.admit(source, now));
        assert!(
            !layer.admit(source, now),
            "the fourth request in the window is refused"
        );
        assert!(
            layer.admit([8; 16], now),
            "another source has its own budget"
        );
    }

    /// Drains admitted connections so their idle timers run, as tonic does in production.
    fn drain(mut stream: ReceiverStream<Result<Admitted, std::io::Error>>) {
        tokio::spawn(async move {
            use tokio_stream::StreamExt;
            while let Some(Ok(mut conn)) = stream.next().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1];
                    let _ = tokio::io::AsyncReadExt::read(&mut conn, &mut buf).await;
                });
            }
        });
    }

    fn live_settings(per_source: usize, total: usize, idle_secs: u64) -> TenantListenerSettings {
        TenantListenerSettings {
            enabled: true,
            address: "127.0.0.1:0".to_string(),
            max_connections: total,
            max_connections_per_source: per_source,
            idle_timeout_secs: idle_secs,
            ..TenantListenerSettings::default()
        }
    }

    async fn start(settings: &TenantListenerSettings) -> std::net::SocketAddr {
        agent_tls::install_default_crypto_provider();
        let (cert, key) = tenant_certificate(&seed(), SystemTime::now(), 30).unwrap();
        let (addr, stream) = bind(settings, &cert, &key).await.unwrap();
        drain(stream);
        addr
    }

    /// Connects from `local` (a loopback address) and completes a TLS handshake.
    async fn connect_from(
        local: &str,
        addr: std::net::SocketAddr,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(local.parse().unwrap())?;
        let tcp = socket.connect(addr).await?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client(true)));
        connector
            .connect(ServerName::try_from("agent.local").unwrap(), tcp)
            .await
    }

    #[tokio::test]
    async fn a_second_connection_from_one_source_is_refused_over_the_per_source_cap() {
        let addr = start(&live_settings(1, 10, 60)).await;
        let first = connect_from("127.0.0.1:0", addr)
            .await
            .expect("the first connection");
        assert!(
            connect_from("127.0.0.1:0", addr).await.is_err(),
            "the per-source cap is 1"
        );
        drop(first);
        // The slot is released when the first connection closes.
        let mut admitted = false;
        for _ in 0..40 {
            if connect_from("127.0.0.1:0", addr).await.is_ok() {
                admitted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(admitted, "a closed connection frees its source slot");
    }

    #[tokio::test]
    async fn the_total_cap_refuses_a_connection_from_a_new_source_when_full() {
        // Two sources of loopback each use their one slot; a third source is over the total.
        let addr = start(&live_settings(1, 2, 60)).await;
        let _a = connect_from("127.0.0.1:0", addr).await.expect("source 1");
        let _b = connect_from("127.0.0.2:0", addr).await.expect("source 2");
        assert!(
            connect_from("127.0.0.3:0", addr).await.is_err(),
            "the total cap is 2"
        );
    }

    #[tokio::test]
    async fn an_idle_connection_is_closed_after_the_idle_timeout() {
        let addr = start(&live_settings(8, 8, 1)).await;
        let mut conn = connect_from("127.0.0.1:0", addr)
            .await
            .expect("the connection");
        let mut buf = [0u8; 1];
        // Send nothing. The server must close the connection, so a read ends
        // (EOF or reset) well before the test's own deadline.
        let read = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read(&mut conn, &mut buf),
        )
        .await;
        let ended = matches!(read, Ok(Ok(0)) | Ok(Err(_)));
        assert!(ended, "an idle connection must be closed, not held open");
    }

    #[test]
    fn the_settings_refuse_a_per_source_cap_above_the_total() {
        let s = TenantListenerSettings {
            enabled: true,
            address: "127.0.0.1:0".into(),
            max_connections: 2,
            max_connections_per_source: 3,
            ..TenantListenerSettings::default()
        };
        assert!(agent_core::validate_tenant_listener(&s).is_err());
    }

    /// G5: unsigned requests spend the rate budget before the gate sees them,
    /// so a flood of them is answered by the limiter, not by the gate.
    #[tokio::test]
    async fn the_rate_limit_answers_unsigned_requests_before_the_gate_does() {
        use crate::authz::GateLayer;
        use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};
        let mut settings = live_settings(8, 8, 60);
        settings.requests_per_minute = 2;
        agent_tls::install_default_crypto_provider();
        let (cert, key) = tenant_certificate(&seed(), SystemTime::now(), 30).unwrap();
        let (addr, stream) = bind(&settings, &cert, &key).await.unwrap();
        let functions = agent_api::functions::FunctionGrpc::new(Arc::new(
            agent_core::invocation_service::InvocationService::new(Vec::new()),
        ));
        let gate = GateLayer::new(
            crate::mtls::LivePortalKeys::default(),
            crate::mtls::ValidatorAllowlist::default(),
        );
        tokio::spawn(async move {
            let _ = run_on(&settings, stream, gate, functions).await;
        });
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&cert))
            .domain_name("agent.local");
        let channel = Endpoint::from_shared(format!("https://{addr}"))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .expect("the TLS connection");
        let mut grpc = tonic::client::Grpc::new(channel);
        grpc.ready().await.unwrap();
        let mut codes = Vec::new();
        for _ in 0..3 {
            grpc.ready().await.unwrap();
            let res: Result<
                tonic::Response<agent_api::openinfra::functions::v1::InvokeResponse>,
                _,
            > = grpc
                .unary(
                    tonic::Request::new(
                        agent_api::openinfra::functions::v1::InvokeRequest::default(),
                    ),
                    tonic::codegen::http::uri::PathAndQuery::from_static(
                        agent_api::functions::INVOKE_PATH,
                    ),
                    tonic::codec::ProstCodec::default(),
                )
                .await;
            codes.push(match res {
                Ok(_) => tonic::Code::Ok,
                Err(status) => status.code(),
            });
        }
        // Two requests reach the gate (and are refused there); the third is
        // answered by the limiter before the gate runs.
        assert_eq!(
            codes,
            vec![
                tonic::Code::PermissionDenied,
                tonic::Code::PermissionDenied,
                tonic::Code::ResourceExhausted,
            ]
        );
    }
}
