//! Who may open a TLS session with the Agent's gRPC server (ADR-027
//! Amendment 1, ADR-013 §3).
//!
//! Two classes of client key exist, both matched on the raw Ed25519 public key
//! of the leaf certificate:
//!
//! - a Portal key pinned in the Agent's configuration (`PortalKeys`);
//! - a Network Validator key in the most recently `ReportHeartbeat`-pushed
//!   allowlist (`ValidatorAllowlist`).
//!
//! No certificate authority takes part: the handshake signature proves the
//! peer holds the key, and the key itself is the identity, so who signed the
//! certificate and its validity dates carry no weight. What each class may
//! call is decided per RPC by `authz`.
//!
//! `tonic::transport::ServerTlsConfig` has no hook for a custom
//! `rustls::server::danger::ClientCertVerifier`, so this module builds the
//! `rustls::ServerConfig` by hand and feeds `tokio_rustls`-accepted streams
//! into `tonic::transport::Server::serve_with_incoming`, tonic's public escape
//! hatch for exactly this case. `tokio_rustls::server::TlsStream<T>` already
//! implements tonic's `Connected` trait, so RPC handlers still see the peer
//! certificate.

use agent_core::PortalKeys;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tracing::warn;

const ALPN_H2: &[u8] = b"h2";

/// How long a pushed validator set is honoured without a newer one: forty
/// heartbeats. Long enough to ride out a Portal restart, short enough that an
/// Agent cut off from its Portals stops honouring an old set.
const VALIDATOR_ALLOWLIST_TTL: Duration = Duration::from_secs(600);

/// The most recently `ReportHeartbeat`-pushed set of active Network
/// Validators' raw 32-byte Ed25519 public keys. `set` fully replaces the
/// previous contents rather than merging into it: a validator that drops
/// out of the active set on one heartbeat is no longer trusted by the very
/// next check after that heartbeat lands, matching ADR-013's "refreshed every
/// heartbeat" contract. A set that stops being refreshed expires after
/// `VALIDATOR_ALLOWLIST_TTL`.
#[derive(Clone, Debug, Default)]
pub struct ValidatorAllowlist {
    pushed: Arc<RwLock<PushedValidators>>,
}

#[derive(Debug, Default)]
struct PushedValidators {
    keys: HashSet<[u8; 32]>,
    /// `None` until the first heartbeat answers (or the first chain read).
    at: Option<Instant>,
    /// The keys came from the finalized chain: they do not expire (EP3).
    from_chain: bool,
    /// A chain client exists: the Control Plane's push is ignored (ADR-013
    /// amendment §1). Set before the first read, so the set fails closed
    /// (empty) until the chain has answered.
    chain_authoritative: bool,
    /// A list has come from the finalized chain in this process. A saved copy is
    /// loaded only while this is false, so it can never replace a newer list (GV1).
    chain_list_seen: bool,
}

impl ValidatorAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    /// The Control Plane's heartbeat push. Ignored once a chain client has
    /// taken authority over the set (`enable_chain_authority`).
    pub fn set(&self, keys: impl IntoIterator<Item = [u8; 32]>) {
        let mut guard = self
            .pushed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.chain_authoritative {
            return;
        }
        guard.keys = keys.into_iter().collect();
        guard.at = Some(Instant::now());
        guard.from_chain = false;
    }

    /// Takes authority over the set for a chain client: from now on the
    /// Control Plane's push is ignored. The set stays empty until a chain
    /// list arrives (or a persisted one is loaded).
    pub fn enable_chain_authority(&self) {
        let mut guard = self
            .pushed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.chain_authoritative = true;
    }

    /// Replaces the set with the finalized chain's active validators. It does
    /// not expire (EP3): the last finalized list stays in force.
    pub fn set_from_chain(&self, keys: impl IntoIterator<Item = [u8; 32]>) {
        let mut guard = self
            .pushed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.keys = keys.into_iter().collect();
        guard.at = Some(Instant::now());
        guard.from_chain = true;
        guard.chain_authoritative = true;
        guard.chain_list_seen = true;
    }

    /// Loads the saved copy of the last finalized list. Refused, and the set left
    /// alone, once a list has come from the chain in this process (GV1). Returns
    /// whether the saved list was applied.
    pub fn set_from_saved(&self, keys: impl IntoIterator<Item = [u8; 32]>) -> bool {
        let mut guard = self
            .pushed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.chain_list_seen {
            return false;
        }
        guard.keys = keys.into_iter().collect();
        guard.at = Some(Instant::now());
        guard.from_chain = true;
        guard.chain_authoritative = true;
        true
    }

    /// Whether a chain read would change the set (the file is written only then).
    pub(crate) fn chain_keys_differ(&self, keys: &[[u8; 32]]) -> bool {
        let guard = self
            .pushed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh: HashSet<[u8; 32]> = keys.iter().copied().collect();
        guard.keys != fresh
    }

    /// How many keys the set holds (for the chain loop's empty-read guard).
    pub fn admitted_count(&self) -> usize {
        self.pushed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys
            .len()
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.contains_at(key, Instant::now())
    }

    pub(crate) fn contains_at(&self, key: &[u8; 32], now: Instant) -> bool {
        let guard = self
            .pushed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.from_chain {
            return guard.keys.contains(key);
        }
        guard
            .at
            .is_some_and(|at| now.saturating_duration_since(at) < VALIDATOR_ALLOWLIST_TTL)
            && guard.keys.contains(key)
    }
}

/// How long the pinned keys are honoured without being read again: six reload
/// intervals. A reload that hangs or stops must not keep its last answer in
/// force, so the set expires on its own.
const PORTAL_KEYS_STALE_AFTER: Duration = Duration::from_secs(30);

/// The pinned Portal keys of a running Agent. The configuration is re-read
/// while it runs (`authz::spawn_reload`), and each read replaces the set as a
/// whole, so removing a key takes effect without a restart. A set that stops
/// being re-read expires.
#[derive(Clone, Debug, Default)]
pub struct LivePortalKeys {
    pinned: Arc<RwLock<PinnedPortals>>,
}

#[derive(Debug)]
struct PinnedPortals {
    keys: PortalKeys,
    read_at: Instant,
}

impl Default for PinnedPortals {
    fn default() -> Self {
        Self {
            keys: PortalKeys::default(),
            read_at: Instant::now(),
        }
    }
}

/// What one re-read changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PortalKeyChange {
    pub added: Vec<[u8; 32]>,
    pub removed: Vec<[u8; 32]>,
}

impl LivePortalKeys {
    /// Records a fresh read of the configuration.
    pub fn replace(&self, keys: PortalKeys) -> PortalKeyChange {
        let mut guard = self
            .pinned
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let change = PortalKeyChange {
            added: keys.not_in(&guard.keys).copied().collect(),
            removed: guard.keys.not_in(&keys).copied().collect(),
        };
        *guard = PinnedPortals {
            keys,
            read_at: Instant::now(),
        };
        change
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.contains_at(key, Instant::now())
    }

    pub fn len(&self) -> usize {
        self.read().keys.len()
    }

    /// The keys as they are now.
    pub fn snapshot(&self) -> PortalKeys {
        self.read().keys.clone()
    }

    /// True once a set that names keys is too old to be honoured. An empty
    /// set, such as the tenant listener's, has nothing to expire.
    pub fn is_stale(&self) -> bool {
        let pinned = self.read();
        !pinned.keys.is_empty()
            && Instant::now().saturating_duration_since(pinned.read_at) >= PORTAL_KEYS_STALE_AFTER
    }

    fn contains_at(&self, key: &[u8; 32], now: Instant) -> bool {
        let pinned = self.read();
        now.saturating_duration_since(pinned.read_at) < PORTAL_KEYS_STALE_AFTER
            && pinned.keys.contains(key)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, PinnedPortals> {
        self.pinned
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl From<PortalKeys> for LivePortalKeys {
    fn from(keys: PortalKeys) -> Self {
        let live = Self::default();
        live.replace(keys);
        live
    }
}

/// Accepts a client certificate whose Ed25519 key is a pinned Portal key or an
/// allowlisted Network Validator key, and nothing else.
///
/// `verify_tls13_signature` checks the handshake signature against the same
/// extracted key, which is what makes matching the public key alone
/// sufficient: one parse of the certificate decides both who the caller is and
/// which key it must prove.
#[derive(Debug)]
struct PinnedClientCertVerifier {
    portals: LivePortalKeys,
    validators: ValidatorAllowlist,
    /// ADR-048 §2: the ED25519-only verification set of the shared provider.
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedClientCertVerifier {
    fn new(portals: LivePortalKeys, validators: ValidatorAllowlist) -> Self {
        Self {
            portals,
            validators,
            algorithms: agent_tls::openinfra_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    /// No CA hints: a Portal or validator certificate is matched by key, and a
    /// hint would make some clients withhold a certificate not issued by it.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        match extract_ed25519_raw_public_key(end_entity.as_ref()) {
            Some(key) if self.portals.contains(&key) || self.validators.contains(&key) => {
                Ok(ClientCertVerified::assertion())
            }
            _ if self.portals.is_stale() => Err(rustls::Error::General(
                "the Portal keys have not been re-read recently, so none is honoured".into(),
            )),
            _ => Err(rustls::Error::General(
                "client key is neither a pinned Portal key nor an active Network Validator key"
                    .into(),
            )),
        }
    }

    /// TLS 1.2 is never negotiated (the provider offers TLS 1.3 suites only),
    /// and this verifier does not offer a second way to check a signature.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::General(
                "client handshake signature is not Ed25519".into(),
            ));
        }
        let key = extract_ed25519_raw_public_key(cert.as_ref()).ok_or_else(|| {
            rustls::Error::General("client certificate has no Ed25519 key".into())
        })?;
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &ed25519_spki(&key),
            dss,
            &self.algorithms,
        )
    }

    // ADR-048 §2 (issue #242): ED25519 only. rustls offers the peer only the
    // schemes in this list for its CertificateVerify.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// The SubjectPublicKeyInfo of a raw Ed25519 key (RFC 8410): a fixed header
/// followed by the 32 key bytes.
fn ed25519_spki(key: &[u8; 32]) -> SubjectPublicKeyInfoDer<'static> {
    const HEADER: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    SubjectPublicKeyInfoDer::from([HEADER.as_slice(), key.as_slice()].concat())
}

/// Parses `der` as an X.509 certificate and returns its raw 32-byte
/// Ed25519 public key, or `None` if it isn't an Ed25519 certificate or
/// fails to parse. A real ASN.1/X.509 parse (via `x509-parser`), not a
/// byte-offset heuristic: the extracted bytes gate the allowlist decision,
/// so extracting the wrong bytes here would be a real authorization bug,
/// not just a cosmetic one.
pub(crate) fn extract_ed25519_raw_public_key(der: &[u8]) -> Option<[u8; 32]> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).ok()?;
    let spki = certificate.public_key();
    if spki.algorithm.algorithm != x509_parser::oid_registry::OID_SIG_ED25519 {
        return None;
    }
    <[u8; 32]>::try_from(spki.subject_public_key.data.as_ref()).ok()
}

// rustls-pemfile 2's `certs`/`private_key` return `rustls_pki_types` DER
// newtypes directly (`CertificateDer<'static>`/`PrivateKeyDer<'static>`,
// the latter already a union of RSA/PKCS8/EC so no manual `Item` match is
// needed any more), replacing 1.x's bare `Vec<u8>` + hand-rolled `Item`
// loop.
pub(crate) fn load_cert_chain(pem: &[u8]) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut Cursor::new(pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("invalid Agent TLS certificate PEM"))
}

pub(crate) fn load_private_key(pem: &[u8]) -> anyhow::Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut Cursor::new(pem))?
        .ok_or_else(|| anyhow::anyhow!("no private key found in Agent TLS key PEM"))
}

pub(crate) fn load_root_store(pem: &[u8]) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let parsed: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut Cursor::new(pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("invalid client CA PEM"))?;
    let (_, ignored) = roots.add_parsable_certificates(parsed);
    if ignored != 0 {
        anyhow::bail!("client CA PEM contained unparsable certificates");
    }
    Ok(roots)
}

/// Builds the `rustls::ServerConfig` backing the Agent's mTLS listener:
/// server identity from `certificate_pem`/`private_key_pem`, and the pinned-key
/// client verifier. `validators` is a live handle -- the caller updates it
/// after each successful heartbeat, and every subsequent handshake reads
/// whatever is currently there.
pub fn build_server_config(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    portals: LivePortalKeys,
    validators: ValidatorAllowlist,
) -> anyhow::Result<rustls::ServerConfig> {
    let cert_chain = load_cert_chain(certificate_pem)?;
    let private_key = load_private_key(private_key_pem)?;
    let verifier = Arc::new(PinnedClientCertVerifier::new(portals, validators));
    let mut config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, private_key)?;
    config.alpn_protocols.push(ALPN_H2.to_vec());
    Ok(config)
}

// ADR-048 §2 / PR #273 review N2 (convergence): the Agent's TLS crypto
// policy -- the ED25519-only verification statics, `openinfra_crypto_provider`
// and `install_default_crypto_provider` -- lives in the shared `agent-tls`
// crate (the strictest of the two former copies: #258's here and
// agent-chain's operator-source copy, converged). `main.rs`'s call site keeps
// working through the re-export below; #258's tests (which exercise
// `openinfra_crypto_provider` directly) import it from `agent_tls` in the test
// module. The direct `rustls-webpki` edge this crate carried for the statics
// is gone with them. #258's merged behaviour is preserved identically: the
// key-exchange and ED25519-verification restrictions are exactly what this
// provider applies (its tests pass against the shared helper), and the
// convergence's added cipher-suite restriction (TLS 1.3 AEAD only) only
// narrows -- see agent-tls's module doc for why that is safe for every peer
// in this repository.
pub use agent_tls::install_default_crypto_provider;

/// TCP keepalive on each accepted socket: after this much idle time the
/// kernel starts probing, one probe per interval, and an unanswered probe
/// resets the connection. This covers a peer that vanished between calls,
/// where the HTTP/2 pings are not sent.
pub const TCP_KEEPALIVE_IDLE: std::time::Duration = std::time::Duration::from_secs(60);
pub const TCP_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// HTTP/2 keepalive for the Agent's gRPC server. A ping that is not
/// answered within the timeout closes the connection, so a peer that has
/// vanished gives its place in the connection count back. tonic 0.12 sends
/// these pings only while a call is open on the connection.
pub const HTTP2_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
pub const HTTP2_KEEPALIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a client may take to finish the TLS handshake before its
/// connection is dropped.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How many TLS handshakes may be in progress at once. A connection that
/// arrives while this many are pending is closed at once, so a flood of
/// silent clients cannot grow the task count without bound.
pub const MAX_PENDING_HANDSHAKES: usize = 256;

/// Connections that have finished the handshake and are still open, across
/// all clients together.
pub const MAX_OPEN_CONNECTIONS: usize = 128;

/// Of those, this many are kept for Control Plane keys: other clients are
/// refused once `MAX_OPEN_CONNECTIONS - CONTROL_PLANE_RESERVE` are open.
pub const CONTROL_PLANE_RESERVE: usize = 32;

/// Most open connections one client key may hold. A Control Plane's normal
/// use (a few channels, many calls on each) stays well below this.
pub const MAX_CONNECTIONS_PER_CLIENT: usize = 32;

#[derive(Default)]
struct OpenConnections {
    total: usize,
    per_client: HashMap<[u8; 32], usize>,
}

/// Counts connections that have finished the handshake. Admission is a
/// lock and a count: it never waits, so a refused connection is closed at
/// once and never holds up another client's stop or call.
#[derive(Clone)]
pub struct ConnectionLimits {
    open: Arc<Mutex<OpenConnections>>,
    max_total: usize,
    reserve: usize,
    max_per_client: usize,
}

impl ConnectionLimits {
    /// `reserve` must not exceed `max_total`; clients other than Control
    /// Plane keys stop at `max_total - reserve`.
    pub fn new(max_total: usize, reserve: usize, max_per_client: usize) -> Self {
        assert!(reserve <= max_total, "the reserve cannot exceed the total");
        Self {
            open: Arc::new(Mutex::new(OpenConnections::default())),
            max_total,
            reserve,
            max_per_client,
        }
    }

    /// The limits the listener uses unless told otherwise.
    pub fn standard() -> Self {
        Self::new(
            MAX_OPEN_CONNECTIONS,
            CONTROL_PLANE_RESERVE,
            MAX_CONNECTIONS_PER_CLIENT,
        )
    }

    /// Admits a connection whose handshake is done, or returns `None` at
    /// once. The slot is freed when the returned value is dropped.
    pub fn admit(&self, client: [u8; 32], control_plane: bool) -> Option<ConnectionSlot> {
        let mut guard = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let open = &mut *guard;
        let ceiling = if control_plane {
            self.max_total
        } else {
            self.max_total - self.reserve
        };
        if open.total >= ceiling {
            return None;
        }
        let held = open.per_client.get(&client).copied().unwrap_or(0);
        if held >= self.max_per_client {
            return None;
        }
        open.total += 1;
        *open.per_client.entry(client).or_insert(0) += 1;
        Some(ConnectionSlot {
            open: Arc::clone(&self.open),
            client,
        })
    }
}

/// One admitted connection's place in the count. Dropping it frees the place.
pub struct ConnectionSlot {
    open: Arc<Mutex<OpenConnections>>,
    client: [u8; 32],
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut guard = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let open = &mut *guard;
        open.total -= 1;
        if let Some(held) = open.per_client.get_mut(&self.client) {
            *held -= 1;
            if *held == 0 {
                open.per_client.remove(&self.client);
            }
        }
    }
}

/// A TLS connection the listener admitted. It holds its place in the
/// connection count until tonic drops it.
pub struct AdmittedConnection {
    stream: TlsStream<TcpStream>,
    _slot: ConnectionSlot,
}

impl AsyncRead for AdmittedConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for AdmittedConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl Connected for AdmittedConnection {
    type ConnectInfo = <TlsStream<TcpStream> as Connected>::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.stream.connect_info()
    }
}

/// The client key the handshake proved, from the certificate the client
/// presented. `None` when the certificate has no Ed25519 key to read.
fn client_key_of(tls: &TlsStream<TcpStream>) -> Option<[u8; 32]> {
    let (_, session) = tls.get_ref();
    let leaf = session.peer_certificates()?.first()?;
    extract_ed25519_raw_public_key(leaf.as_ref())
}

/// Unfinished handshakes one source may hold at once, once the pending
/// places are half taken. A source is an IPv4 address, or an IPv6 /64: the
/// hosts behind one prefix share one limit. Below that fill level every
/// source may use the places it needs, so a shared address is not refused
/// while the listener is idle.
pub const MAX_PENDING_PER_SOURCE: usize = 8;

/// Who a connection comes from, for the per-source limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKey {
    V4(std::net::Ipv4Addr),
    /// The upper 64 bits of an IPv6 address: its /64.
    V6Prefix(u64),
}

impl SourceKey {
    pub fn of(ip: std::net::IpAddr) -> Self {
        match ip {
            std::net::IpAddr::V4(address) => Self::V4(address),
            std::net::IpAddr::V6(address) => match address.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4),
                None => Self::V6Prefix((u128::from(address) >> 64) as u64),
            },
        }
    }
}

/// Counts unfinished handshakes per source. A slot is held from accept until
/// the handshake ends, and a source at its limit is turned away at once.
#[derive(Clone)]
pub struct PendingBySource {
    counts: Arc<Mutex<HashMap<SourceKey, usize>>>,
    max_per_source: usize,
}

/// One unfinished handshake's place in its source's count.
pub struct PendingSource {
    counts: Arc<Mutex<HashMap<SourceKey, usize>>>,
    source: SourceKey,
}

impl PendingBySource {
    pub fn new(max_per_source: usize) -> Self {
        Self {
            counts: Arc::new(Mutex::new(HashMap::new())),
            max_per_source,
        }
    }

    /// `contended` says the listener's pending places are half taken or
    /// more. The per-source limit applies only then; the count is kept either way.
    pub fn admit(&self, source: SourceKey, contended: bool) -> Option<PendingSource> {
        let mut guard = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = guard.entry(source).or_insert(0);
        if contended && *held >= self.max_per_source {
            return None;
        }
        *held += 1;
        Some(PendingSource {
            counts: Arc::clone(&self.counts),
            source,
        })
    }
}

impl Drop for PendingSource {
    fn drop(&mut self) {
        let mut guard = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(held) = guard.get_mut(&self.source) {
            *held -= 1;
            if *held == 0 {
                guard.remove(&self.source);
            }
        }
    }
}

/// Binds `addr` and returns a stream of TLS-terminated connections ready
/// for `tonic::transport::Server::serve_with_incoming`, with the default
/// handshake and connection limits.
pub fn incoming(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    portals: LivePortalKeys,
) -> ReceiverStream<Result<AdmittedConnection, std::io::Error>> {
    incoming_with_limits(
        listener,
        acceptor,
        portals,
        HANDSHAKE_TIMEOUT,
        MAX_PENDING_HANDSHAKES,
        ConnectionLimits::standard(),
    )
}

/// As `incoming`, with every limit given explicitly so tests can use small
/// values. Each accepted TCP connection's handshake runs on its own task so
/// one slow or hostile client can't stall new connections. Once a handshake
/// finishes, its client key decides admission: a Control Plane key may use
/// all of `limits`, any other key only what is left after the reserve, and
/// no key more than its share. A connection that is refused, times out or
/// fails is closed and never forwarded: yielding an `Err` here would abort
/// tonic's whole accept loop (see `tonic-0.12.3`'s `try_stream!`, which
/// propagates the first `Err` with `?`), which one bad client must not be
/// able to trigger.
pub fn incoming_with_limits(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    portals: LivePortalKeys,
    handshake_timeout: std::time::Duration,
    max_pending: usize,
    limits: ConnectionLimits,
) -> ReceiverStream<Result<AdmittedConnection, std::io::Error>> {
    let (sender, receiver) = tokio::sync::mpsc::channel(64);
    let pending = Arc::new(tokio::sync::Semaphore::new(max_pending));
    let by_source = PendingBySource::new(MAX_PENDING_PER_SOURCE);
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    warn!(%error, "mTLS listener accept failed");
                    continue;
                }
            };
            let contended = pending.available_permits() <= max_pending / 2;
            let source_slot = match by_source.admit(SourceKey::of(peer.ip()), contended) {
                Some(slot) => slot,
                None => {
                    warn!("mTLS listener: too many pending handshakes from this source, connection closed");
                    drop(stream);
                    continue;
                }
            };
            let permit = match pending.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    warn!("mTLS listener: too many pending handshakes, connection closed");
                    drop(stream);
                    continue;
                }
            };
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(TCP_KEEPALIVE_IDLE)
                .with_interval(TCP_KEEPALIVE_INTERVAL);
            if let Err(error) = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive) {
                warn!(%error, "mTLS listener: TCP keepalive could not be set");
            }
            let acceptor = acceptor.clone();
            let sender = sender.clone();
            let portals = portals.clone();
            let limits = limits.clone();
            tokio::spawn(async move {
                let handshake =
                    tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await;
                drop(permit);
                drop(source_slot);
                let tls = match handshake {
                    Ok(Ok(tls)) => tls,
                    Ok(Err(error)) => {
                        warn!(%error, "mTLS handshake rejected");
                        return;
                    }
                    Err(_) => {
                        warn!("mTLS handshake timed out");
                        return;
                    }
                };
                let Some(client) = client_key_of(&tls) else {
                    warn!("mTLS connection without a readable client key, closed");
                    return;
                };
                let control_plane = portals.contains(&client);
                let Some(slot) = limits.admit(client, control_plane) else {
                    warn!("mTLS listener: connection limit reached for this client, closed");
                    return;
                };
                let _ = sender
                    .send(Ok(AdmittedConnection {
                        stream: tls,
                        _slot: slot,
                    }))
                    .await;
            });
        }
    });
    ReceiverStream::new(receiver)
}

/// Convenience wrapper combining `build_server_config` and `incoming` the
/// way `handle_start`'s non-dev branch needs them.
pub async fn serve_incoming(
    addr: SocketAddr,
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    portals: LivePortalKeys,
    validators: ValidatorAllowlist,
) -> anyhow::Result<ReceiverStream<Result<AdmittedConnection, std::io::Error>>> {
    let config = build_server_config(
        certificate_pem,
        private_key_pem,
        portals.clone(),
        validators,
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(addr).await?;
    Ok(incoming(listener, acceptor, portals))
}

#[cfg(test)]
mod tests {
    use super::*;
    // PR #273 review N2 (convergence): the provider itself lives in the
    // shared agent-tls crate; #258's tests below exercise it directly, so
    // they import it here (the bin target no longer references it --
    // main.rs goes through the file-level install_default_crypto_provider
    // re-export). NamedGroup likewise: only these tests name it now.
    use agent_tls::openinfra_crypto_provider;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ED25519};
    use rustls::NamedGroup;

    fn empty_params() -> CertificateParams {
        CertificateParams::new(Vec::<String>::new()).unwrap()
    }

    /// A minimal, self-contained PKI fixture: a CA, a client cert it
    /// issued (models the Control Plane's client cert), and an unrelated
    /// self-signed cert with its own known raw Ed25519 key (models a
    /// Network Validator's cert, per ADR-011 §2).
    struct Fixture {
        ca_issued_client_der: Vec<u8>,
        ca_issued_client_key_pem: Vec<u8>,
        ca_issued_client_raw_key: [u8; 32],
        self_signed_der: Vec<u8>,
        self_signed_raw_key: [u8; 32],
        server_cert_pem: Vec<u8>,
        server_key_pem: Vec<u8>,
    }

    fn build_fixture() -> Fixture {
        // Every test below eventually builds a rustls ServerConfig/
        // ClientConfig or constructs PinnedClientCertVerifier directly,
        // each needing the process-default CryptoProvider resolved -- see
        // install_default_crypto_provider's doc comment.
        install_default_crypto_provider();
        let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut ca_params = empty_params();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "openinfra-test-ca");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let client_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut client_params = empty_params();
        client_params
            .distinguished_name
            .push(DnType::CommonName, "control-plane-client");
        let client_cert = client_params
            .signed_by(&client_key, &ca_cert, &ca_key)
            .unwrap();

        let validator_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let raw_key: [u8; 32] = validator_key.public_key_raw().try_into().unwrap();
        let mut validator_params = empty_params();
        validator_params
            .distinguished_name
            .push(DnType::CommonName, "network-validator");
        let validator_cert = validator_params.self_signed(&validator_key).unwrap();

        let server_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let server_params = CertificateParams::new(vec!["agent.local".to_string()]).unwrap();
        let server_cert = server_params.self_signed(&server_key).unwrap();

        Fixture {
            ca_issued_client_der: client_cert.der().to_vec(),
            ca_issued_client_raw_key: client_key.public_key_raw().try_into().unwrap(),
            ca_issued_client_key_pem: client_key.serialize_pem().into_bytes(),
            self_signed_der: validator_cert.der().to_vec(),
            self_signed_raw_key: raw_key,
            server_cert_pem: server_cert.pem().into_bytes(),
            server_key_pem: server_key.serialize_pem().into_bytes(),
        }
    }

    /// Control Plane keys may use every connection; other keys stop at the
    /// reserve, and a closed connection frees its place at once.
    #[test]
    fn control_plane_keeps_its_reserve_and_others_are_refused_at_once() {
        let limits = ConnectionLimits::new(3, 1, 3);
        let a = limits.admit([1; 32], false).expect("first client");
        let b = limits.admit([2; 32], false).expect("second client");
        assert!(
            limits.admit([3; 32], false).is_none(),
            "a third client is over the room left to others"
        );
        let cp = limits
            .admit([9; 32], true)
            .expect("a Control Plane key uses the reserve");
        assert!(
            limits.admit([9; 32], true).is_none(),
            "nothing is admitted past the total"
        );
        drop(a);
        assert!(
            limits.admit([3; 32], false).is_none(),
            "the Control Plane connection still holds a place, so others stay out"
        );
        drop(b);
        assert!(
            limits.admit([3; 32], false).is_some(),
            "a closed connection frees its place for others"
        );
        drop(cp);
    }

    /// One client key cannot hold more than its share, whatever the total.
    #[test]
    fn one_client_cannot_hold_more_than_its_share() {
        let limits = ConnectionLimits::new(10, 0, 2);
        let x1 = limits.admit([1; 32], false);
        let x2 = limits.admit([1; 32], false);
        assert!(x1.is_some() && x2.is_some());
        assert!(
            limits.admit([1; 32], false).is_none(),
            "the third connection of one key is refused"
        );
        assert!(
            limits.admit([2; 32], false).is_some(),
            "another key still gets in"
        );
    }

    /// A self-signed client certificate and its raw Ed25519 key, for a
    /// validator-style client in the handshake test.
    fn self_signed_client(name: &str) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = empty_params();
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        let raw: [u8; 32] = key.public_key_raw().try_into().unwrap();
        (cert.der().to_vec(), key.serialize_pem().into_bytes(), raw)
    }

    /// With the room for other clients full, a second such client is closed
    /// at once while a Control Plane client is admitted straight away.
    #[tokio::test]
    async fn control_plane_is_admitted_while_other_clients_are_turned_away() {
        use tokio::io::AsyncReadExt;
        use tokio_stream::StreamExt;

        let fixture = build_fixture();
        let (first_der, first_key, first_raw) = self_signed_client("validator-one");
        let (second_der, second_key, second_raw) = self_signed_client("validator-two");
        let validators = ValidatorAllowlist::new();
        validators.set([first_raw, second_raw]);
        let portals =
            LivePortalKeys::from(PortalKeys::from_iter([fixture.ca_issued_client_raw_key]));
        let config = build_server_config(
            &fixture.server_cert_pem,
            &fixture.server_key_pem,
            portals.clone(),
            validators,
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Room for one client that is not a Control Plane, and one kept for it.
        let mut incoming = incoming_with_limits(
            listener,
            acceptor,
            portals,
            std::time::Duration::from_secs(5),
            8,
            ConnectionLimits::new(2, 1, 1),
        );
        let wait = std::time::Duration::from_secs(5);

        let server_pem = fixture.server_cert_pem.clone();
        let _first_client = connect_as(addr, &server_pem, first_der, &first_key).await;
        let first = tokio::time::timeout(wait, incoming.next())
            .await
            .expect("the first validator is admitted")
            .expect("the stream stays open")
            .expect("no error");

        let mut second_client = connect_as(addr, &server_pem, second_der, &second_key).await;
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(wait, second_client.read(&mut buf))
            .await
            .expect("the refused validator is closed at once")
            .unwrap_or(0);
        assert_eq!(n, 0, "the second validator gets no connection");

        let _control_plane = connect_as(
            addr,
            &server_pem,
            fixture.ca_issued_client_der.clone(),
            &fixture.ca_issued_client_key_pem,
        )
        .await;
        let control_plane = tokio::time::timeout(wait, incoming.next())
            .await
            .expect("the Control Plane is admitted while the others are refused")
            .expect("the stream stays open")
            .expect("no error");
        let tcp = &control_plane.stream.get_ref().0;
        let socket = socket2::SockRef::from(tcp);
        assert!(
            socket.keepalive().unwrap(),
            "an accepted socket has TCP keepalive on, so a vanished peer is noticed"
        );
        assert_eq!(socket.keepalive_time().unwrap(), TCP_KEEPALIVE_IDLE);

        drop((first, control_plane));
    }

    /// Connects as `cert_der` with `key_pem` and returns the client side of
    /// a finished handshake.
    async fn connect_as(
        addr: SocketAddr,
        server_pem: &[u8],
        cert_der: Vec<u8>,
        key_pem: &[u8],
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut roots = RootCertStore::empty();
        for cert in load_cert_chain(server_pem).unwrap() {
            roots.add(cert).unwrap();
        }
        let key = load_private_key(key_pem).unwrap();
        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![CertificateDer::from(cert_der)], key)
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        connector
            .connect("agent.local".try_into().unwrap(), tcp)
            .await
            .unwrap()
    }

    /// One source cannot hold every pending handshake: its own limit is
    /// reached first, and another source still gets in.
    #[test]
    fn one_source_cannot_hold_all_the_pending_handshakes() {
        let by_source = PendingBySource::new(2);
        let source = SourceKey::of("192.0.2.1".parse().unwrap());
        let first = by_source.admit(source, true);
        let second = by_source.admit(source, true);
        assert!(first.is_some() && second.is_some());
        assert!(
            by_source.admit(source, true).is_none(),
            "the third from one source is refused"
        );
        assert!(
            by_source
                .admit(SourceKey::of("192.0.2.2".parse().unwrap()), true)
                .is_some(),
            "another source still gets in"
        );
        drop(first);
        assert!(
            by_source.admit(source, true).is_some(),
            "a finished handshake frees its place"
        );
    }

    /// While the places are not half taken, one source may hold more than
    /// its share, so a shared address is not refused on an idle listener.
    #[test]
    fn a_source_is_not_limited_while_the_listener_is_idle() {
        let by_source = PendingBySource::new(1);
        let source = SourceKey::of("192.0.2.1".parse().unwrap());
        let first = by_source.admit(source, false);
        let second = by_source.admit(source, false);
        assert!(first.is_some() && second.is_some());
        assert!(
            by_source.admit(source, true).is_none(),
            "once contended, the limit applies"
        );
    }

    /// The hosts behind one IPv6 /64 share one limit; another /64 does not.
    #[test]
    fn ipv6_hosts_share_their_prefix_limit() {
        let by_source = PendingBySource::new(1);
        let host = |text: &str| SourceKey::of(text.parse().unwrap());
        let first = by_source.admit(host("2001:db8:0:1::1"), true);
        assert!(first.is_some());
        assert!(
            by_source
                .admit(host("2001:db8:0:1:ffff::2"), true)
                .is_none(),
            "a second host in the same /64 is refused"
        );
        let other = by_source.admit(host("2001:db8:0:2::1"), true);
        assert!(other.is_some(), "another /64 gets its own limit");
    }

    /// An IPv4 address seen through an IPv6 socket counts as that IPv4 address.
    #[test]
    fn an_ipv4_mapped_address_counts_as_ipv4() {
        assert_eq!(
            SourceKey::of("::ffff:192.0.2.9".parse().unwrap()),
            SourceKey::of("192.0.2.9".parse().unwrap())
        );
    }

    /// A call that never answers. Its only job is to keep one request open.
    #[derive(Clone)]
    struct HeldCall;

    impl tonic::server::NamedService for HeldCall {
        const NAME: &'static str = "openinfra.test.v1.Held";
    }

    impl tonic::codegen::Service<tonic::codegen::http::Request<tonic::body::BoxBody>> for HeldCall {
        type Response = tonic::codegen::http::Response<tonic::body::BoxBody>;
        type Error = std::convert::Infallible;
        type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: tonic::codegen::http::Request<tonic::body::BoxBody>) -> Self::Future {
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                Ok(tonic::codegen::http::Response::new(tonic::body::boxed(
                    http_body_util::Empty::new(),
                )))
            })
        }
    }

    /// Writes one HPACK header as a literal without indexing.
    fn push_literal_header(out: &mut Vec<u8>, name: &str, value: &str) {
        out.push(0x00);
        for part in [name, value] {
            assert!(
                part.len() < 127,
                "header parts this short need no length prefix"
            );
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
    }

    /// The HTTP/2 preface, empty settings, and one request's headers, with
    /// no END_STREAM: the call stays open for the server until it gives up.
    fn open_call_bytes() -> Vec<u8> {
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        out.extend_from_slice(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0]);
        let mut headers = Vec::new();
        for (name, value) in [
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/openinfra.test.v1.Held/Call"),
            (":authority", "agent.local"),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
        ] {
            push_literal_header(&mut headers, name, value);
        }
        let len = headers.len();
        out.extend_from_slice(&[
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
            0x1,
            0x4,
            0,
            0,
            0,
            1,
        ]);
        out.extend_from_slice(&headers);
        out
    }

    /// A peer that opens a call and then goes silent, without closing its
    /// socket, gives its place back once the server's keepalive gives up.
    #[tokio::test]
    async fn a_silent_peer_mid_call_gives_its_place_back() {
        use tokio::io::AsyncWriteExt;

        let fixture = build_fixture();
        let portals =
            LivePortalKeys::from(PortalKeys::from_iter([fixture.ca_issued_client_raw_key]));
        let config = build_server_config(
            &fixture.server_cert_pem,
            &fixture.server_key_pem,
            portals.clone(),
            ValidatorAllowlist::new(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limits = ConnectionLimits::new(1, 0, 1);
        let incoming = incoming_with_limits(
            listener,
            acceptor,
            portals,
            std::time::Duration::from_secs(5),
            8,
            limits.clone(),
        );
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .http2_keepalive_interval(Some(std::time::Duration::from_millis(100)))
                .http2_keepalive_timeout(Some(std::time::Duration::from_millis(300)))
                .add_service(HeldCall)
                .serve_with_incoming(incoming)
                .await
        });

        let mut peer = connect_as(
            addr,
            &fixture.server_cert_pem,
            fixture.ca_issued_client_der.clone(),
            &fixture.ca_issued_client_key_pem,
        )
        .await;
        peer.write_all(&open_call_bytes()).await.unwrap();

        // The server admits the peer once its handshake is done: wait until
        // the only place is taken (a probe that gets it drops it at once).
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if limits.admit([7; 32], false).is_none() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the peer is admitted");

        // The peer never reads again, so its keepalive answers never come.
        // The server must close the connection and give the place back.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Some(slot) = limits.admit([7; 32], false) {
                    drop(slot);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the place comes back after the peer goes silent");

        server.abort();
        drop(peer);
    }

    /// A client that never starts its handshake must not hold a pending
    /// slot past the timeout, and must not keep a second client out
    /// while the first is still silent: with one slot, the second client
    /// is closed at once, and once the first times out a new client
    /// gets its handshake started again.
    #[tokio::test]
    async fn a_silent_client_holds_a_slot_only_until_the_timeout() {
        use tokio::io::AsyncReadExt;
        use tokio_stream::StreamExt;
        let fixture = build_fixture();
        let config = build_server_config(
            &fixture.server_cert_pem,
            &fixture.server_key_pem,
            LivePortalKeys::default(),
            ValidatorAllowlist::default(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut incoming = incoming_with_limits(
            listener,
            acceptor,
            LivePortalKeys::default(),
            std::time::Duration::from_millis(200),
            1,
            ConnectionLimits::standard(),
        );

        // First client connects and stays silent: it takes the only slot.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        // Second client is refused at once: the server closes it.
        let mut refused = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), refused.read(&mut buf))
            .await
            .expect("the refused connection must close promptly")
            .unwrap();
        assert_eq!(
            n, 0,
            "the second silent client is closed while the first holds the slot"
        );

        // The first client is dropped after the handshake timeout.
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), silent.read(&mut buf))
            .await
            .expect("the silent handshake must time out")
            .unwrap();
        assert_eq!(n, 0, "the silent client is closed at the timeout");

        // The slot is free again: nothing is forwarded for a silent client.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), incoming.next())
                .await
                .is_err(),
            "no connection is forwarded from silent clients"
        );
    }

    #[test]
    fn extracts_raw_key_from_self_signed_ed25519_certificate() {
        let fixture = build_fixture();
        let extracted = extract_ed25519_raw_public_key(&fixture.self_signed_der)
            .expect("Ed25519 SPKI should parse");
        assert_eq!(extracted, fixture.self_signed_raw_key);
    }

    fn verify(
        verifier: &PinnedClientCertVerifier,
        der: &[u8],
    ) -> Result<ClientCertVerified, rustls::Error> {
        verifier.verify_client_cert(&CertificateDer::from(der.to_vec()), &[], UnixTime::now())
    }

    #[test]
    fn ca_issued_certificate_is_accepted_only_when_its_key_is_pinned() {
        let fixture = build_fixture();
        let unpinned = PinnedClientCertVerifier::new(
            PortalKeys::from_iter([fixture.self_signed_raw_key]).into(),
            ValidatorAllowlist::new(),
        );
        assert!(verify(&unpinned, &fixture.ca_issued_client_der).is_err());

        let pinned = PinnedClientCertVerifier::new(
            PortalKeys::from_iter([fixture.ca_issued_client_raw_key]).into(),
            ValidatorAllowlist::new(),
        );
        assert!(verify(&pinned, &fixture.ca_issued_client_der).is_ok());
    }

    #[test]
    fn empty_configuration_accepts_no_certificate() {
        let fixture = build_fixture();
        let verifier =
            PinnedClientCertVerifier::new(LivePortalKeys::default(), ValidatorAllowlist::new());
        assert!(verify(&verifier, &fixture.ca_issued_client_der).is_err());
        assert!(verify(&verifier, &fixture.self_signed_der).is_err());
    }

    #[test]
    fn allowlisted_self_signed_validator_key_is_accepted() {
        let fixture = build_fixture();
        let allowlist = ValidatorAllowlist::new();
        allowlist.set([fixture.self_signed_raw_key]);
        let verifier = PinnedClientCertVerifier::new(LivePortalKeys::default(), allowlist);
        let result = verify(&verifier, &fixture.self_signed_der);
        assert!(
            result.is_ok(),
            "allowlisted validator key must be accepted: {result:?}"
        );
    }

    #[test]
    fn superseded_allowlist_entry_is_no_longer_accepted() {
        let fixture = build_fixture();
        let allowlist = ValidatorAllowlist::new();
        allowlist.set([fixture.self_signed_raw_key]);
        let verifier = PinnedClientCertVerifier::new(LivePortalKeys::default(), allowlist.clone());
        let end_entity = CertificateDer::from(fixture.self_signed_der.clone());

        // First handshake: this validator is active, so it's accepted.
        assert!(verifier
            .verify_client_cert(&end_entity, &[], UnixTime::now())
            .is_ok());

        // A newer heartbeat pushes a set that no longer includes this
        // validator (it dropped out of the active set) -- `set` fully
        // replaces, it doesn't merge.
        allowlist.set([[0xBB; 32]]);

        let result = verifier.verify_client_cert(&end_entity, &[], UnixTime::now());
        assert!(
            result.is_err(),
            "a superseded allowlist entry must no longer be accepted: {result:?}"
        );
    }

    #[test]
    fn build_server_config_succeeds_with_valid_pem_material() {
        let fixture = build_fixture();
        let config = build_server_config(
            &fixture.server_cert_pem,
            &fixture.server_key_pem,
            LivePortalKeys::default(),
            ValidatorAllowlist::new(),
        );
        assert!(config.is_ok(), "server config build failed: {config:?}");
        assert_eq!(config.unwrap().alpn_protocols, vec![ALPN_H2.to_vec()]);
    }

    /// ADR-048 §2 (issue #242): the provider every Agent TLS endpoint
    /// installs offers only X25519 and X25519MLKEM768 key exchange.
    /// aws-lc-rs's default list also carries SECP256R1/SECP384R1 (the
    /// NIST P-256/P-384 curves ADR-048 §1 prohibits); the filter must
    /// remove them, keep X25519, and keep X25519MLKEM768 wherever the
    /// backend offers it.
    #[test]
    fn openinfra_provider_limits_key_exchange_to_adr048_groups() {
        let provider = openinfra_crypto_provider();
        let groups: Vec<NamedGroup> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert!(
            groups.contains(&NamedGroup::X25519),
            "X25519 must stay available: {groups:?}"
        );
        for group in &groups {
            assert!(
                matches!(group, NamedGroup::X25519 | NamedGroup::X25519MLKEM768),
                "ADR-048 §1 prohibits the {group:?} key-exchange group"
            );
        }
        let backend_offers_hybrid = rustls::crypto::aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .any(|group| group.name() == NamedGroup::X25519MLKEM768);
        if backend_offers_hybrid {
            assert!(
                groups.contains(&NamedGroup::X25519MLKEM768),
                "X25519MLKEM768 must be kept where the backend offers it (ADR-048 §2): {groups:?}"
            );
        }
    }

    /// ADR-048 §2 (issue #242): the mTLS verifier accepts Ed25519 client
    /// certificate signatures only -- no ECDSA_NISTP256_SHA256 (webpki's
    /// default, and a NIST-curve signature) and no RSA scheme.
    #[test]
    fn supported_verify_schemes_are_ed25519_only() {
        install_default_crypto_provider();
        let verifier =
            PinnedClientCertVerifier::new(LivePortalKeys::default(), ValidatorAllowlist::new());
        assert_eq!(
            verifier.supported_verify_schemes(),
            vec![SignatureScheme::ED25519]
        );
    }

    /// End-to-end sanity check that `build_server_config` + `incoming`'s
    /// `TlsAcceptor` actually complete a real TLS 1.3 handshake against a
    /// real client, on top of the focused `PinnedClientCertVerifier`
    /// unit tests above (which already cover all four
    /// accept/reject/allowlist-supersession cases directly). This proves
    /// the plumbing (cert/key loading, ALPN, `serve_with_incoming`'s
    /// `TlsAcceptor` usage) works, not just the verifier logic in
    /// isolation.
    #[tokio::test]
    async fn full_handshake_accepts_pinned_client() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fixture = build_fixture();

        let server_config = build_server_config(
            &fixture.server_cert_pem,
            &fixture.server_key_pem,
            PortalKeys::from_iter([fixture.ca_issued_client_raw_key]).into(),
            ValidatorAllowlist::new(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await
        });

        let mut client_root_store = RootCertStore::empty();
        for cert in load_cert_chain(&fixture.server_cert_pem).unwrap() {
            client_root_store.add(cert).unwrap();
        }
        let client_identity = CertificateDer::from(fixture.ca_issued_client_der);
        let client_key = load_private_key(&fixture.ca_issued_client_key_pem).unwrap();
        let client_config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(client_root_store)
            .with_client_auth_cert(vec![client_identity], client_key)
            .unwrap();
        let client_connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = "agent.local".try_into().unwrap();
        let mut client_stream = client_connector.connect(server_name, tcp).await.unwrap();
        client_stream.write_all(b"ping").await.unwrap();

        let mut server_stream = accept_task.await.unwrap().unwrap();
        let mut buffer = [0u8; 4];
        server_stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ping");
    }

    /// ADR-048 §2 (issue #242 owner review, #260 item 2): the
    /// process-default provider verifies ED25519 signatures only.
    /// webpki's default set -- ECDSA_NISTP256_SHA256 (a NIST-curve
    /// signature) and the RSA schemes included -- is replaced, so every
    /// rustls client resolving through this provider (tonic's outbound
    /// Control-Plane connection included) offers the peer only ED25519 in
    /// `signature_algorithms` and verifies certificate chains against the
    /// same single algorithm, with no tonic hook.
    #[test]
    fn openinfra_provider_limits_signature_verification_to_ed25519() {
        let provider = openinfra_crypto_provider();
        let algorithms = &provider.signature_verification_algorithms;
        assert_eq!(
            algorithms.supported_schemes(),
            vec![SignatureScheme::ED25519],
            "the provider must offer only ED25519 (ADR-048 §2)"
        );
        assert_eq!(
            algorithms.all.len(),
            1,
            "the certificate-chain verification set must carry exactly one algorithm (ED25519)"
        );
    }

    /// ADR-048 §1 (issue #242 owner review, #260 item 2): an ECDSA P-256
    /// server -- a leaf key type ADR-048 prohibits outright -- must make
    /// the Agent's client handshake fail when the client resolves its
    /// cryptography through the process-default provider, exactly what
    /// tonic's outbound Control-Plane connection does. The server below
    /// runs the FULL aws-lc-rs default provider and would happily sign
    /// CertificateVerify with its P-256 key; only the client's
    /// ED25519-only verification set stands in the way. The Ed25519
    /// control at the end proves the failure comes from the server's key
    /// type, not from the harness.
    ///
    /// The prohibited server material is a committed testdata fixture --
    /// the ADR-048 §5 denylist excludes testdata/ from its scan, the
    /// repository's sanctioned home for deliberately non-compliant curve
    /// material (same rule the Go-side P-256 fixtures follow); no
    /// NIST-curve identifier appears in code.
    #[tokio::test]
    async fn full_handshake_fails_against_ecdsa_p256_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        install_default_crypto_provider();

        let cert_pem =
            std::fs::read("testdata/ecdsa-p256-server.crt").expect("read ECDSA server certificate");
        let key_pem =
            std::fs::read("testdata/ecdsa-p256-server.key").expect("read ECDSA server key");
        let cert_chain = load_cert_chain(&cert_pem).unwrap();
        let private_key = load_private_key(&key_pem).unwrap();

        // The non-compliant server: full aws-lc-rs defaults, any certificate
        // chain, any handshake signature scheme it likes. TLS 1.3 only, per
        // this repository's "every listener requires TLS 1.3" rule.
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 protocol versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .expect("build ECDSA server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await
        });

        // The Agent's client shape: ClientConfig::builder() resolves the
        // process-default CryptoProvider -- openinfra_crypto_provider(),
        // with its ED25519-only signature verification.
        let mut client_root_store = RootCertStore::empty();
        for cert in load_cert_chain(&cert_pem).unwrap() {
            client_root_store.add(cert).unwrap();
        }
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(client_root_store)
            .with_no_client_auth();
        let client_connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = "ecdsa-p256.local".try_into().unwrap();
        let result = client_connector.connect(server_name, tcp).await;
        assert!(
            result.is_err(),
            "an ECDSA P-256 server must fail the Agent's client handshake (ADR-048 §1)"
        );
        let _ = accept_task.await;

        // Control: the same client shape completes against an Ed25519
        // server -- same harness, same provider, only the server's key
        // type differs.
        let fixture = build_fixture();
        let control_chain = load_cert_chain(&fixture.server_cert_pem).unwrap();
        let control_key = load_private_key(&fixture.server_key_pem).unwrap();
        let control_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 protocol versions")
        .with_no_client_auth()
        .with_single_cert(control_chain, control_key)
        .expect("build Ed25519 control server config");
        let control_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(control_config));
        let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = control_listener.local_addr().unwrap();
        let control_accept_task = tokio::spawn(async move {
            let (stream, _) = control_listener.accept().await.unwrap();
            control_acceptor.accept(stream).await
        });

        let mut control_root_store = RootCertStore::empty();
        for cert in load_cert_chain(&fixture.server_cert_pem).unwrap() {
            control_root_store.add(cert).unwrap();
        }
        let control_client_config = rustls::ClientConfig::builder()
            .with_root_certificates(control_root_store)
            .with_no_client_auth();
        let control_connector = tokio_rustls::TlsConnector::from(Arc::new(control_client_config));
        let tcp = TcpStream::connect(control_addr).await.unwrap();
        let server_name = "agent.local".try_into().unwrap();
        let mut client_stream = control_connector
            .connect(server_name, tcp)
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "the Ed25519 control server must complete the same client's handshake: {error}"
                )
            });
        client_stream.write_all(b"ping").await.unwrap();

        let mut control_server_stream = control_accept_task.await.unwrap().unwrap();
        let mut buffer = [0u8; 4];
        control_server_stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ping");
    }

    /// A certificate is public: presenting a pinned one without holding its
    /// private key must fail the handshake.
    #[test]
    fn validator_set_expires_when_it_stops_being_refreshed() {
        let allowlist = ValidatorAllowlist::new();
        let key = [7; 32];
        assert!(!allowlist.contains(&key));
        let before = Instant::now();
        allowlist.set([key]);
        let after = Instant::now();
        assert!(allowlist.contains_at(&key, before + VALIDATOR_ALLOWLIST_TTL / 2));
        assert!(!allowlist.contains_at(&key, after + VALIDATOR_ALLOWLIST_TTL));
        // The next heartbeat brings it back.
        allowlist.set([key]);
        assert!(allowlist.contains(&key));
    }

    #[test]
    fn portal_keys_that_stop_being_read_expire() {
        let key = [3; 32];
        let before = Instant::now();
        let portals = LivePortalKeys::from(PortalKeys::from_iter([key]));
        let after = Instant::now();
        assert!(!portals.is_stale());
        assert!(portals.contains_at(&key, before + PORTAL_KEYS_STALE_AFTER / 2));
        assert!(!portals.contains_at(&key, after + PORTAL_KEYS_STALE_AFTER));
    }

    #[test]
    fn a_saved_copy_never_replaces_a_list_that_came_from_the_chain() {
        let saved = ValidatorAllowlist::new();
        saved.enable_chain_authority();
        assert!(
            saved.set_from_saved([[1u8; 32]]),
            "a fresh set takes the saved copy"
        );
        assert!(saved.contains_at(&[1u8; 32], Instant::now()));

        let live = ValidatorAllowlist::new();
        live.enable_chain_authority();
        live.set_from_chain([[2u8; 32]]);
        assert!(
            !live.set_from_saved([[9u8; 32]]),
            "a saved copy is refused after a chain list"
        );
        assert!(live.contains_at(&[2u8; 32], Instant::now()));
        assert!(!live.contains_at(&[9u8; 32], Instant::now()));
    }

    #[test]
    fn a_read_reports_the_keys_it_added_and_removed() {
        let portals = LivePortalKeys::from(PortalKeys::from_iter([[1; 32], [2; 32]]));
        let change = portals.replace(PortalKeys::from_iter([[2; 32], [3; 32]]));
        assert_eq!(change.added, vec![[3; 32]]);
        assert_eq!(change.removed, vec![[1; 32]]);
        assert_eq!(
            portals.replace(PortalKeys::from_iter([[2; 32], [3; 32]])),
            PortalKeyChange::default()
        );
    }

    #[tokio::test]
    async fn pinned_certificate_without_its_private_key_is_refused() {
        use rustls::client::ResolvesClientCert;
        use rustls::sign::CertifiedKey;

        #[derive(Debug)]
        struct Fixed(Arc<CertifiedKey>);
        impl ResolvesClientCert for Fixed {
            fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
            fn has_certs(&self) -> bool {
                true
            }
        }

        let fixture = build_fixture();
        let server_config = build_server_config(
            &fixture.server_cert_pem,
            &fixture.server_key_pem,
            PortalKeys::from_iter([fixture.ca_issued_client_raw_key]).into(),
            ValidatorAllowlist::new(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.map(|_| ())
        });

        let mut roots = RootCertStore::empty();
        for cert in load_cert_chain(&fixture.server_cert_pem).unwrap() {
            roots.add(cert).unwrap();
        }
        let other_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(
            &load_private_key(other_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
        let impostor = CertifiedKey::new(
            vec![CertificateDer::from(fixture.ca_issued_client_der)],
            signer,
        );
        let client_config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(Fixed(Arc::new(impostor))));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        // TLS 1.3: the client finishes first, so the refusal shows server-side.
        let _client = connector
            .connect("agent.local".try_into().unwrap(), tcp)
            .await;
        let refused = accept_task.await.unwrap().unwrap_err();
        assert!(refused.to_string().contains("BadSignature"), "{refused}");
    }
}
