//! `agent-tls` -- the Provider Agent's single source of truth for its TLS
//! crypto policy (ADR-048 §2, docs/adr/048-no-nist-p256.md).
//!
//! One explicit [`rustls::crypto::CryptoProvider`] for every Agent TLS
//! endpoint, built once and shared -- so no endpoint can fall back to a
//! library default and the policy has exactly one definition. Two consumers
//! wire it in (PR #273 review, N2 convergence):
//!
//! - `agent-cli`'s `mtls.rs`: the mTLS gRPC server (`ServerConfig`), tonic's
//!   outbound Control-Plane connection and `reqwest`'s qcow2 fetches (all via
//!   the process-default install), re-exporting [`openinfra_crypto_provider`]
//!   and [`install_default_crypto_provider`];
//! - `agent-chain`'s `source_operator.rs`: the operator-node source's
//!   `https://` client config.
//!
//! # Why a dedicated crate (the dependency-graph choice, documented)
//!
//! `agent-core` is the base crate every `agent-*` crate depends on; a
//! rustls/webpki dependency there would spread TLS into the graphs of
//! `agent-api`, `agent-executor` and `agent-inventory`, which terminate no
//! TLS at all. A dedicated crate keeps the graph honest: only the two crates
//! that actually do TLS depend on `agent-tls`. `rustls` and `rustls-webpki`
//! are already resolved in the workspace lockfile (both consumers used them),
//! so this adds dependency edges only -- no new packages, no marginal build
//! cost. It also makes the ADR-048 policy a discoverable, named source of
//! truth rather than a module buried in core; the CI denylist (ADR-048 §5)
//! keeps covering this crate's sources like every other.
//!
//! # The profile (the strictest of the two former copies)
//!
//! - key exchange: `X25519` + `X25519MLKEM768` only (the hybrid post-quantum
//!   group kept "where the backend offers it", ADR-048 §2's settled Open
//!   question 2);
//! - signature verification: `ED25519` ONLY -- webpki's default set (what
//!   aws-lc-rs's provider carries) accepts `ECDSA_NISTP256_SHA256` and the
//!   RSA schemes, both prohibited for Agent-accepted material;
//! - cipher suites: the three TLS 1.3 AEAD suites only -- TLS 1.2's
//!   handshake-signature surface adds nothing the Agent needs and one more
//!   drift axis (this restriction is what agent-chain's copy added over #258's;
//!   the convergence adopts the strictest of the two);
//! - **CA-required is the CALL SITES' contract, not this provider's**: a
//!   provider cannot enforce it, so each endpoint enforces its own --
//!   agent-chain's operator source refuses an `https://` endpoint without a
//!   configured root bundle (no insecure fallback exists), and agent-cli's
//!   mTLS server always configures the client-CA store.
//!
//! #258's merged behaviour is preserved identically: its key-exchange and
//! ED25519-verification restrictions are exactly this provider's (its tests
//! in `agent-cli/src/mtls.rs` keep passing against the re-export), and the
//! added cipher-suite restriction only narrows (TLS 1.2 off) -- every peer in
//! this repository (Go control plane, rustls nodes, registries) speaks
//! TLS 1.3.

/// The ED25519-only verification-algorithm set ADR-048 §2 requires
/// (issue #242 owner review, #260 item 2): `static` items because
/// `WebPkiSupportedAlgorithms`' fields are `&'static` (rustls consults
/// them for every certificate-chain and handshake signature).
/// `webpki::aws_lc_rs::ED25519` is the aws-lc-rs-backed implementation of
/// the trait rustls's `WebPkiSupportedAlgorithms` expects.
static ED25519_ONLY_ALGORITHMS: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[webpki::aws_lc_rs::ED25519];
static ED25519_ONLY_MAPPING: &[(
    rustls::SignatureScheme,
    &[&dyn rustls::pki_types::SignatureVerificationAlgorithm],
)] = &[(rustls::SignatureScheme::ED25519, ED25519_ONLY_ALGORITHMS)];

/// What the VM image client may verify besides Ed25519 (ADR-048 Amendment 1): in the handshake,
/// RSA-PSS with SHA-256 for a key of 2048 bits or more; in a certificate chain, RSA PKCS#1 v1.5 with
/// SHA-256 for a key of 2048 bits or more. No SHA-1, no ECDSA.
static IMAGE_CLIENT_ALGORITHMS: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ED25519,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
];
static IMAGE_CLIENT_MAPPING: &[(
    rustls::SignatureScheme,
    &[&dyn rustls::pki_types::SignatureVerificationAlgorithm],
)] = &[
    (
        rustls::SignatureScheme::ED25519,
        &[webpki::aws_lc_rs::ED25519],
    ),
    (
        rustls::SignatureScheme::RSA_PSS_SHA256,
        &[webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
    ),
];

/// The provider of the VM image client only (ADR-048 Amendment 1, the one exception to §2's
/// ED25519-only rule): the same groups and cipher suites as [`openinfra_crypto_provider`], with the
/// signature set widened as above. It is never installed process-wide: the image client takes it
/// through its own TLS configuration, and every other client keeps the ED25519-only provider.
pub fn image_client_crypto_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = openinfra_crypto_provider();
    provider.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
        all: IMAGE_CLIENT_ALGORITHMS,
        mapping: IMAGE_CLIENT_MAPPING,
    };
    provider
}

/// The `CryptoProvider` every Agent TLS endpoint uses: aws-lc-rs's
/// default backend with ADR-048 §2's restrictions applied -- the strictest
/// of the two former copies (#258's in agent-cli, agent-chain's in
/// source_operator), converged per PR #273 review N2.
///
/// aws-lc-rs's `DEFAULT_KX_GROUPS` is `[X25519, SECP256R1, SECP384R1,
/// X25519MLKEM768]` -- the two SECP entries are the NIST P-256/P-384
/// curves ADR-048 §1 prohibits, which rustls would negotiate whenever a
/// peer offered only those. Filtering the list down to X25519 and
/// X25519MLKEM768 (the hybrid post-quantum group, kept "where the
/// provider offers it" per ADR-048 §2 -- aws-lc-rs does, last in default
/// preference order, which `retain` preserves) closes that gap for every
/// endpoint resolving through this provider: agent-cli's mTLS
/// `ServerConfig`, tonic's `ClientTlsConfig` (the Agent's outbound
/// connection to the Control Plane), `reqwest`'s qcow2 image fetches, and
/// agent-chain's operator-node client.
///
/// ADR-048 §1/§2 (issue #242 owner review, #260 item 2) restricts
/// signature verification the same way: webpki's default set -- what
/// aws-lc-rs's provider carries -- accepts ECDSA_NISTP256_SHA256 (and the
/// other NIST-curve schemes) plus the RSA schemes, so a client resolving
/// through the process default would verify an ECDSA P-256 or RSA server
/// handshake signature and certificate chain. Replacing
/// `signature_verification_algorithms` with the ED25519-only set below
/// makes every rustls client using this provider -- tonic's included --
/// refuse those server handshake signatures with no tonic hook: the
/// client offers the peer only ED25519 in `signature_algorithms`, and the
/// same set backs every WebPki certificate-chain check.
///
/// The cipher suites are restricted to the three TLS 1.3 AEAD suites
/// (agent-chain's copy's addition, adopted here as the strictest of the
/// two): TLS 1.2's handshake-signature surface adds nothing the Agent
/// needs and one more drift axis. With only TLS 1.3 suites available, a
/// config built from this provider cannot negotiate TLS 1.2 even if its
/// protocol versions allow it -- the repository's "every listener requires
/// TLS 1.3" posture enforced at the provider level.
///
/// A pure function -- no global state -- so the restriction is
/// unit-testable without installing anything process-wide.
pub fn openinfra_crypto_provider() -> rustls::crypto::CryptoProvider {
    use rustls::NamedGroup;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups.retain(|group| {
        matches!(
            group.name(),
            NamedGroup::X25519 | NamedGroup::X25519MLKEM768
        )
    });
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        )
    });
    provider.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
        all: ED25519_ONLY_ALGORITHMS,
        mapping: ED25519_ONLY_MAPPING,
    };
    // The retain() calls above can only shrink the lists; an empty kx list
    // would mean the backend offers none of the allowed groups -- a build
    // misconfiguration, refused loudly rather than handshaking with nothing.
    assert!(
        !provider.kx_groups.is_empty(),
        "the TLS backend offers no ADR-048 §2 key-exchange group"
    );
    provider
}

/// Installs [`openinfra_crypto_provider`] as the process-wide rustls
/// `CryptoProvider`, once.
///
/// agent-cli's mTLS `ServerConfig`/`WebPkiClientVerifier` construction,
/// tonic's own internal TLS config building (`main.rs`'s
/// `connect_control_plane_with_identity`, via `ClientTlsConfig`) and
/// agent-chain's operator-node client all resolve their cryptography through
/// rustls's *process-default* `CryptoProvider` rather than one threaded
/// through explicitly. Relying on rustls's automatic "exactly one of the
/// ring/aws-lc-rs crate features is enabled" resolution is not safe in this
/// workspace: `agent-executor` also depends on `reqwest` (for qcow2
/// boot-image fetches), whose `rustls-tls` feature pulls in rustls's `ring`
/// feature alongside the `aws_lc_rs` feature tonic/tokio-rustls's own "tls"
/// feature already enables. With both crate features compiled into the same
/// binary, automatic resolution is ambiguous and panics the first time any
/// code builds a rustls config without an explicit provider
/// (`CryptoProvider::get_default_or_install_from_crate_features`'s own panic
/// message). Installing explicitly, once, before any TLS code path runs
/// removes that ambiguity: aws-lc-rs is the same backend tokio-rustls
/// already defaults to, so which cryptography actually verifies certificates
/// and handshakes is unchanged -- with the deliberate ADR-048 §2
/// (issue #242) restrictions: the installed provider is
/// `openinfra_crypto_provider()`, whose key-exchange groups are filtered to
/// X25519 and X25519MLKEM768, whose signature verification is restricted to
/// ED25519, and whose cipher suites are the TLS 1.3 AEAD set -- so no rustls
/// endpoint in this process can negotiate the NIST P-256/P-384 groups
/// aws-lc-rs's defaults carry, and no client of this process accepts an
/// ECDSA or RSA server handshake signature.
///
/// Idempotent: `install_default` only ever takes effect on the first call
/// in a process; every later call (multiple tests sharing one test
/// binary, or an accidental second call from `main`) is a harmless no-op.
pub fn install_default_crypto_provider() {
    let _ = openinfra_crypto_provider().install_default();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    /// ADR-048 §2 (issue #242): the provider every Agent TLS endpoint
    /// installs offers only X25519 and X25519MLKEM768 key exchange.
    /// aws-lc-rs's default list also carries SECP256R1/SECP384R1 (the
    /// NIST P-256/P-384 curves ADR-048 §1 prohibits); the filter must
    /// remove them, keep X25519, and keep X25519MLKEM768 wherever the
    /// backend offers it.
    #[test]
    fn provider_limits_key_exchange_to_adr048_groups() {
        let provider = openinfra_crypto_provider();
        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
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
            .any(|g| g.name() == NamedGroup::X25519MLKEM768);
        if backend_offers_hybrid {
            assert!(
                groups.contains(&NamedGroup::X25519MLKEM768),
                "X25519MLKEM768 must be kept where the backend offers it (ADR-048 §2): {groups:?}"
            );
        }
    }

    /// ADR-048 §2 (issue #242 owner review, #260 item 2): the provider
    /// verifies ED25519 signatures only -- webpki's default set (ECDSA
    /// NIST curves + RSA) is replaced.
    #[test]
    fn provider_verifies_ed25519_only() {
        let provider = openinfra_crypto_provider();
        let algorithms = &provider.signature_verification_algorithms;
        assert_eq!(
            algorithms.supported_schemes(),
            vec![rustls::SignatureScheme::ED25519],
            "the provider must offer only ED25519 (ADR-048 §2)"
        );
        assert_eq!(
            algorithms.all.len(),
            1,
            "the certificate-chain verification set must carry exactly one algorithm (ED25519)"
        );
    }

    /// The strictest-of-two addition (agent-chain's copy, adopted by the
    /// convergence): TLS 1.3 AEAD cipher suites only -- no TLS 1.2 surface.
    #[test]
    fn provider_offers_tls13_aead_suites_only() {
        let provider = openinfra_crypto_provider();
        assert!(!provider.cipher_suites.is_empty());
        for suite in &provider.cipher_suites {
            assert!(
                matches!(
                    suite.suite(),
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                ),
                "only TLS 1.3 AEAD suites are offered, got {:?}",
                suite.suite()
            );
        }
    }

    /// The provider is non-empty by construction (the assert in
    /// `openinfra_crypto_provider` would panic otherwise); this pins that a
    /// healthy aws-lc-rs backend yields a usable provider.
    #[test]
    fn provider_is_usable() {
        let provider = openinfra_crypto_provider();
        assert!(!provider.kx_groups.is_empty());
        assert!(!provider.cipher_suites.is_empty());
    }
}

#[cfg(test)]
mod image_client_tests {
    use super::*;

    #[test]
    fn image_provider_adds_only_the_amendment_1_rsa_algorithms() {
        let provider = image_client_crypto_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        assert!(schemes.contains(&rustls::SignatureScheme::ED25519));
        assert!(schemes.contains(&rustls::SignatureScheme::RSA_PSS_SHA256));
        // No SHA-1, no ECDSA, and no RSA-PSS with SHA-384 or SHA-512 (ADR-048 Amendment 1).
        for refused in [
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
        ] {
            assert!(
                !schemes.contains(&refused),
                "{refused:?} must not be offered"
            );
        }
    }

    #[test]
    fn the_process_default_provider_keeps_ed25519_only() {
        // The image client's widening must not leak into the provider every other endpoint uses.
        let provider = openinfra_crypto_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        assert_eq!(schemes, vec![rustls::SignatureScheme::ED25519]);
    }
}
