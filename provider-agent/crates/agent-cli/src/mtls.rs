//! Second mTLS client class for the Agent's gRPC server (ADR-013 §3).
//!
//! Before this module, the Agent trusted exactly one thing: a client
//! certificate chaining to the Control Plane's CA
//! (`tonic::transport::ServerTlsConfig::client_ca_root`). ADR-013 adds a
//! second, independent trust basis: a client certificate is also accepted
//! if its raw Ed25519 public key is in the most recently
//! `ReportHeartbeat`-pushed Network Validator allowlist, even though that
//! certificate is self-signed and never chains to the Control Plane's CA
//! (ADR-011 §2's explicit no-separate-validator-PKI decision).
//!
//! `tonic::transport::ServerTlsConfig` has no hook to plug in a custom
//! `rustls::server::danger::ClientCertVerifier` -- it always builds one of
//! rustls's fixed verifiers internally from a single CA `Certificate`
//! (see the vendored `tonic-0.12.3/src/transport/service/tls.rs`, which is
//! not part of tonic's public API). So this module drops one layer lower:
//! it builds a `rustls::ServerConfig` by hand with a custom verifier, then
//! feeds `tokio_rustls::TlsAcceptor`-wrapped connections into
//! `tonic::transport::Server::serve_with_incoming`, tonic's public escape
//! hatch for exactly this case. `tokio_rustls::server::TlsStream<T>`
//! already implements tonic's `Connected` trait (`tonic`'s "tls" feature
//! provides a blanket impl for the very type `tokio_rustls::TlsAcceptor`
//! produces), so no adapter type is needed to satisfy
//! `serve_with_incoming`'s bounds.
//!
//! Ported from rustls 0.21's `ClientCertVerifier` trait (tonic 0.10) to
//! rustls 0.23's `server::danger::ClientCertVerifier` (tonic 0.12+) --
//! same two-trust-basis logic, on a reshaped trait surface:
//!
//! - `verify_client_cert`'s `end_entity`/`intermediates` are now
//!   `&CertificateDer<'_>`/`&[CertificateDer<'_>]` (the `rustls-pki-types`
//!   DER newtypes replacing 0.21's bare `rustls::Certificate(Vec<u8>)`),
//!   and `now` is a `pki_types::UnixTime` rather than `std::time::
//!   SystemTime`. The CA-chain-or-allowlisted-key decision logic itself is
//!   unchanged: try the CA path first, only fall back to the allowlist on
//!   its failure, never let the allowlist override a successful CA
//!   verification.
//! - `client_auth_root_subjects` is renamed `root_hint_subjects` (same
//!   contract: the subjects the server hints to the client during the
//!   handshake).
//! - `AllowAnyAuthenticatedClient::new(roots)` (a concrete rustls type) is
//!   replaced by `WebPkiClientVerifier::builder(Arc::new(roots)).build()`
//!   (a fallible builder returning `Arc<dyn ClientCertVerifier>`) -- the
//!   same "require a certificate chaining to one of these roots" CA
//!   verifier, just constructed through 0.23's builder API. `ca` below
//!   holds that trait object instead of the old concrete type.
//! - `verify_tls12_signature`/`verify_tls13_signature` are new *required*
//!   trait methods in 0.23 (0.21 supplied them as default methods backed
//!   by the same webpki verification internally, so the old impl never
//!   had to mention them). Delegated here to `self.ca`'s own
//!   implementation, which is exactly the same "does this signature
//!   verify against the presented certificate's own SubjectPublicKeyInfo"
//!   check the old default performed -- it validates the handshake
//!   signature against whatever certificate was presented, independent of
//!   how that certificate's trust was established, so it applies
//!   identically to a CA-chained certificate and an allowlisted
//!   self-signed one. A validator cannot pass this verifier without a
//!   valid signature over its self-signed certificate's own key, matching
//!   how a Control-Plane-issued client can't either -- exactly the same
//!   guarantee the 0.21 code's doc comment described, now explicit
//!   instead of inherited.
//! - `supported_verify_schemes` is the third new required method, and the
//!   one place this module deliberately does *not* delegate: ADR-048 §2
//!   (issue #242) restricts it to `ED25519` only. webpki's default list
//!   -- what rustls 0.21 used internally -- also accepts
//!   ECDSA_NISTP256_SHA256 and the RSA/PSS schemes; ADR-048 §1 prohibits
//!   every NIST curve, and every OpenInfra leaf certificate is Ed25519
//!   (ADR-027's issuance rule, plus ADR-048's move of the dev server
//!   certificate off RSA), so no legitimate client needs any other
//!   scheme. Listing only ED25519 is what makes an RSA or ECDSA client
//!   certificate fail the handshake even when its chain verifies: rustls
//!   offers the peer only the schemes in this list for its
//!   CertificateVerify.

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    DigitallySignedStruct, DistinguishedName, NamedGroup, RootCertStore, SignatureScheme,
};
use std::collections::HashSet;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tracing::warn;

const ALPN_H2: &[u8] = b"h2";

/// The most recently `ReportHeartbeat`-pushed set of active Network
/// Validators' raw 32-byte Ed25519 public keys. `set` fully replaces the
/// previous contents rather than merging into it: a validator that drops
/// out of the active set on one heartbeat is no longer trusted by the very
/// next mTLS handshake evaluated after that heartbeat lands, matching
/// ADR-013's "refreshed every heartbeat" contract and the "expired
/// allowlist entry rejected" test both ADR-011 and ADR-013 call for.
#[derive(Clone, Debug, Default)]
pub struct ValidatorAllowlist {
    keys: Arc<RwLock<HashSet<[u8; 32]>>>,
}

impl ValidatorAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, keys: impl IntoIterator<Item = [u8; 32]>) {
        let mut guard = self
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = keys.into_iter().collect();
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        let guard = self
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.contains(key)
    }
}

/// Accepts a client certificate under either trust basis ADR-013 §3
/// describes. `verify_client_cert` tries the unchanged Control-Plane-CA
/// chain check first; only on its failure does it fall back to an exact
/// raw-public-key match against `allowlist`. The fallback can only ever
/// *add* acceptance on top of the pre-existing CA path -- it never runs,
/// and can never override, a successful CA verification.
///
/// Signature verification (that the peer actually holds the private key
/// for the certificate it presented) is unaffected: `verify_tls12_signature`/
/// `verify_tls13_signature` below, delegated to `self.ca`, validate the
/// handshake signature against whatever certificate was presented,
/// independent of how that certificate's trust was established. A
/// validator cannot pass this verifier without a valid signature over its
/// self-signed certificate's own key, matching how a Control-Plane-issued
/// client can't either.
///
/// `#[derive(Debug)]`: rustls 0.23's `ClientCertVerifier` trait requires
/// `Debug` (0.21's did not) -- `ca`'s `Arc<dyn ClientCertVerifier>` and
/// `ValidatorAllowlist` both already implement it.
#[derive(Debug)]
struct AllowlistClientCertVerifier {
    ca: Arc<dyn ClientCertVerifier>,
    allowlist: ValidatorAllowlist,
}

impl AllowlistClientCertVerifier {
    fn new(client_ca_roots: RootCertStore, allowlist: ValidatorAllowlist) -> anyhow::Result<Self> {
        let ca = WebPkiClientVerifier::builder(Arc::new(client_ca_roots))
            .build()
            .map_err(|error| {
                anyhow::anyhow!("build Control-Plane-CA client certificate verifier: {error}")
            })?;
        Ok(Self { ca, allowlist })
    }
}

impl ClientCertVerifier for AllowlistClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.ca.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if let Ok(verified) = self.ca.verify_client_cert(end_entity, intermediates, now) {
            return Ok(verified);
        }
        match extract_ed25519_raw_public_key(end_entity.as_ref()) {
            Some(key) if self.allowlist.contains(&key) => Ok(ClientCertVerified::assertion()),
            _ => Err(rustls::Error::General(
                "client certificate is neither Control-Plane-issued nor an allowlisted Network Validator key"
                    .into(),
            )),
        }
    }

    // Required as of rustls 0.23 (0.21 supplied these as default trait
    // methods); delegated to the CA verifier's own implementation, which
    // checks the signature against the presented certificate's own
    // SubjectPublicKeyInfo only -- unaffected by which of the two trust
    // bases above accepted the certificate. See this module's doc comment
    // for the full old-API-to-new-API mapping.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.ca.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.ca.verify_tls13_signature(message, cert, dss)
    }

    // ADR-048 §2 (issue #242): ED25519 only -- deliberately NOT delegated
    // to the webpki-backed CA verifier like the two methods above.
    // webpki's default list includes ECDSA_NISTP256_SHA256 and the
    // RSA/PSS schemes; ADR-048 §1 prohibits every NIST curve, and every
    // OpenInfra leaf certificate is Ed25519, so no legitimate client
    // needs another scheme. Restricting the list is what makes an RSA or
    // ECDSA client certificate fail the handshake even when its chain
    // verifies: rustls offers the peer only these schemes for its
    // CertificateVerify. See this module's doc comment for the full
    // old-API-to-new-API mapping.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Parses `der` as an X.509 certificate and returns its raw 32-byte
/// Ed25519 public key, or `None` if it isn't an Ed25519 certificate or
/// fails to parse. A real ASN.1/X.509 parse (via `x509-parser`), not a
/// byte-offset heuristic: the extracted bytes gate the allowlist decision,
/// so extracting the wrong bytes here would be a real authorization bug,
/// not just a cosmetic one.
fn extract_ed25519_raw_public_key(der: &[u8]) -> Option<[u8; 32]> {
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
fn load_cert_chain(pem: &[u8]) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut Cursor::new(pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("invalid Agent TLS certificate PEM"))
}

fn load_private_key(pem: &[u8]) -> anyhow::Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut Cursor::new(pem))?
        .ok_or_else(|| anyhow::anyhow!("no private key found in Agent TLS key PEM"))
}

fn load_root_store(pem: &[u8]) -> anyhow::Result<RootCertStore> {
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
/// server identity from `certificate_pem`/`private_key_pem`, and the dual
/// CA-chain-or-allowlisted-key client verifier described on
/// `AllowlistClientCertVerifier`. `allowlist` is a live handle -- the
/// caller updates it after each successful heartbeat, and every
/// subsequent handshake reads whatever is currently there.
pub fn build_server_config(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    client_ca_pem: &[u8],
    allowlist: ValidatorAllowlist,
) -> anyhow::Result<rustls::ServerConfig> {
    let cert_chain = load_cert_chain(certificate_pem)?;
    let private_key = load_private_key(private_key_pem)?;
    let roots = load_root_store(client_ca_pem)?;
    // rustls 0.23's `ServerConfig::builder()` already resolves the
    // process-default `CryptoProvider` (aws-lc-rs, pulled in transitively
    // via tokio-rustls's default features) on its own -- 0.21's
    // `.with_safe_defaults()` step no longer exists because there is no
    // longer a choice to make explicit here.
    let verifier = Arc::new(AllowlistClientCertVerifier::new(roots, allowlist)?);
    let mut config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, private_key)?;
    config.alpn_protocols.push(ALPN_H2.to_vec());
    Ok(config)
}

/// The `CryptoProvider` every Agent TLS endpoint uses: aws-lc-rs's
/// default backend with ADR-048 §2's key-exchange restriction applied.
///
/// aws-lc-rs's `DEFAULT_KX_GROUPS` is `[X25519, SECP256R1, SECP384R1,
/// X25519MLKEM768]` -- the two SECP entries are the NIST P-256/P-384
/// curves ADR-048 §1 prohibits, which rustls would negotiate whenever a
/// peer offered only those. Filtering the list down to X25519 and
/// X25519MLKEM768 (the hybrid post-quantum group, kept "where the
/// provider offers it" per ADR-048 §2 -- aws-lc-rs does, last in default
/// preference order, which `retain` preserves) closes that gap for every
/// endpoint resolving through this provider: this module's mTLS
/// `ServerConfig`, tonic's `ClientTlsConfig` (the Agent's outbound
/// connection to the Control Plane), and `reqwest`'s qcow2 image fetches.
///
/// A pure function -- no global state -- so the restriction is
/// unit-testable without installing anything process-wide.
pub fn openinfra_crypto_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups.retain(|group| {
        matches!(
            group.name(),
            NamedGroup::X25519 | NamedGroup::X25519MLKEM768
        )
    });
    provider
}

/// Installs [`openinfra_crypto_provider`] as the process-wide rustls
/// `CryptoProvider`, once.
///
/// Both this module's `ServerConfig`/`WebPkiClientVerifier` construction
/// above and tonic's own internal TLS config building (`main.rs`'s
/// `connect_control_plane_with_identity`, via `ClientTlsConfig`) resolve
/// their cryptography through rustls's *process-default* `CryptoProvider`
/// rather than one threaded through explicitly. Relying on rustls's
/// automatic "exactly one of the ring/aws-lc-rs crate features is enabled"
/// resolution is not safe in this workspace: `agent-executor` also depends
/// on `reqwest` (for qcow2 boot-image fetches), whose `rustls-tls` feature
/// pulls in rustls's `ring` feature alongside the `aws_lc_rs` feature
/// tonic/tokio-rustls's own "tls" feature already enables. With both crate
/// features compiled into the same binary, automatic resolution is
/// ambiguous and panics the first time any code builds a rustls config
/// without an explicit provider (`CryptoProvider::
/// get_default_or_install_from_crate_features`'s own panic message).
/// Installing explicitly, once, before any TLS code path runs removes that
/// ambiguity: aws-lc-rs is the same backend tokio-rustls already defaults
/// to, so which cryptography actually verifies certificates and handshakes
/// is unchanged -- with one deliberate ADR-048 §2 (issue #242) addition:
/// the installed provider is `openinfra_crypto_provider()`, whose
/// key-exchange groups are filtered to X25519 and X25519MLKEM768, so no
/// rustls endpoint in this process can negotiate the NIST P-256/P-384
/// groups aws-lc-rs's defaults carry.
///
/// Idempotent: `install_default` only ever takes effect on the first call
/// in a process; every later call (multiple tests sharing one test
/// binary, or an accidental second call from `main`) is a harmless no-op.
pub fn install_default_crypto_provider() {
    let _ = openinfra_crypto_provider().install_default();
}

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
    client_ca_pem: &[u8],
    allowlist: ValidatorAllowlist,
) -> anyhow::Result<ReceiverStream<Result<TlsStream<TcpStream>, std::io::Error>>> {
    let config = build_server_config(certificate_pem, private_key_pem, client_ca_pem, allowlist)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(addr).await?;
    Ok(incoming(listener, acceptor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ED25519};

    fn empty_params() -> CertificateParams {
        CertificateParams::new(Vec::<String>::new()).unwrap()
    }

    /// A minimal, self-contained PKI fixture: a CA, a client cert it
    /// issued (models the Control Plane's client cert), and an unrelated
    /// self-signed cert with its own known raw Ed25519 key (models a
    /// Network Validator's cert, per ADR-011 §2).
    struct Fixture {
        client_ca_pem: Vec<u8>,
        ca_issued_client_der: Vec<u8>,
        ca_issued_client_key_pem: Vec<u8>,
        self_signed_der: Vec<u8>,
        self_signed_raw_key: [u8; 32],
        server_cert_pem: Vec<u8>,
        server_key_pem: Vec<u8>,
    }

    fn build_fixture() -> Fixture {
        // Every test below eventually builds a rustls ServerConfig/
        // ClientConfig or constructs AllowlistClientCertVerifier directly,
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
            client_ca_pem: ca_cert.pem().into_bytes(),
            ca_issued_client_der: client_cert.der().to_vec(),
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

    #[test]
    fn ca_chained_certificate_is_accepted_without_allowlist_entry() {
        let fixture = build_fixture();
        let roots = load_root_store(&fixture.client_ca_pem).unwrap();
        let verifier =
            AllowlistClientCertVerifier::new(roots, ValidatorAllowlist::new() /* empty */).unwrap();
        let end_entity = CertificateDer::from(fixture.ca_issued_client_der);
        let result = verifier.verify_client_cert(&end_entity, &[], UnixTime::now());
        assert!(
            result.is_ok(),
            "CA-chained certificate must still be accepted: {result:?}"
        );
    }

    #[test]
    fn allowlisted_self_signed_validator_key_is_accepted() {
        let fixture = build_fixture();
        let roots = load_root_store(&fixture.client_ca_pem).unwrap();
        let allowlist = ValidatorAllowlist::new();
        allowlist.set([fixture.self_signed_raw_key]);
        let verifier = AllowlistClientCertVerifier::new(roots, allowlist).unwrap();
        let end_entity = CertificateDer::from(fixture.self_signed_der);
        let result = verifier.verify_client_cert(&end_entity, &[], UnixTime::now());
        assert!(
            result.is_ok(),
            "allowlisted validator key must be accepted: {result:?}"
        );
    }

    #[test]
    fn certificate_neither_ca_chained_nor_allowlisted_is_rejected() {
        let fixture = build_fixture();
        let roots = load_root_store(&fixture.client_ca_pem).unwrap();
        // Allowlist is non-empty but doesn't contain this certificate's key.
        let allowlist = ValidatorAllowlist::new();
        allowlist.set([[0xAA; 32]]);
        let verifier = AllowlistClientCertVerifier::new(roots, allowlist).unwrap();
        let end_entity = CertificateDer::from(fixture.self_signed_der);
        let result = verifier.verify_client_cert(&end_entity, &[], UnixTime::now());
        assert!(
            result.is_err(),
            "neither CA-chained nor allowlisted certificate must be rejected"
        );
    }

    #[test]
    fn superseded_allowlist_entry_is_no_longer_accepted() {
        let fixture = build_fixture();
        let roots = load_root_store(&fixture.client_ca_pem).unwrap();
        let allowlist = ValidatorAllowlist::new();
        allowlist.set([fixture.self_signed_raw_key]);
        let verifier = AllowlistClientCertVerifier::new(roots, allowlist.clone()).unwrap();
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
            &fixture.client_ca_pem,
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
        let fixture = build_fixture();
        let roots = load_root_store(&fixture.client_ca_pem).unwrap();
        let verifier = AllowlistClientCertVerifier::new(roots, ValidatorAllowlist::new()).unwrap();
        assert_eq!(
            verifier.supported_verify_schemes(),
            vec![SignatureScheme::ED25519]
        );
    }

    /// End-to-end sanity check that `build_server_config` + `incoming`'s
    /// `TlsAcceptor` actually complete a real TLS 1.3 handshake against a
    /// real client, on top of the focused `AllowlistClientCertVerifier`
    /// unit tests above (which already cover all four
    /// accept/reject/allowlist-supersession cases directly). This proves
    /// the plumbing (cert/key loading, ALPN, `serve_with_incoming`'s
    /// `TlsAcceptor` usage) works, not just the verifier logic in
    /// isolation.
    #[tokio::test]
    async fn full_handshake_accepts_ca_chained_client() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fixture = build_fixture();

        let server_config = build_server_config(
            &fixture.server_cert_pem,
            &fixture.server_key_pem,
            &fixture.client_ca_pem,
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
}
