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
use std::collections::HashSet;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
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

/// Binds `addr` and returns a stream of TLS-terminated connections ready
/// for `tonic::transport::Server::serve_with_incoming`. Each accepted TCP
/// connection's handshake runs on its own task so one slow or hostile
/// client can't stall new connections; a failed accept() or handshake is
/// logged and dropped, never forwarded through the stream -- yielding an
/// `Err` there would abort tonic's whole accept loop (see
/// `tonic-0.10.2/src/transport/server/incoming.rs`'s `try_stream!`, which
/// propagates the first `Err` with `?`), which one bad client must not be
/// able to trigger.
pub fn incoming(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
) -> ReceiverStream<Result<TlsStream<TcpStream>, std::io::Error>> {
    let (sender, receiver) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let (stream, _peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    warn!(%error, "mTLS listener accept failed");
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                match acceptor.accept(stream).await {
                    Ok(tls) => {
                        let _ = sender.send(Ok(tls)).await;
                    }
                    Err(error) => {
                        warn!(%error, "mTLS handshake rejected");
                    }
                }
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
) -> anyhow::Result<ReceiverStream<Result<TlsStream<TcpStream>, std::io::Error>>> {
    let config = build_server_config(certificate_pem, private_key_pem, portals, validators)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(addr).await?;
    Ok(incoming(listener, acceptor))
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
