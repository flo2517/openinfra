//! ADR-084 amendment 1: the replica certificate. The provider's identity signs,
//! once and offline, a certificate binding a queue node's Ed25519 key to one chain
//! and one provider. The Go reader (`control-plane/internal/queuereplica`) verifies
//! it against the provider's current key from the finalized registry.
//!
//! The signed message is fixed, and the shared vector
//! `testdata/replica-cert-vectors.json` (same file as the Go side) keeps the two in
//! step: domain || genesis (32) || provider (32) || node key (32) || u8 length ||
//! purpose || issued_at (u64 BE) || not_after (u64 BE).

use crate::identity::Ed25519IdentityManager;
use ed25519_dalek::{Verifier, VerifyingKey};

/// The domain tag the certificate message starts with.
pub const DOMAIN: &str = "openinfra-queue-replica-cert-v1";
/// The only purpose a replica certificate may carry.
pub const PURPOSE: &str = "queue replica";
/// The longest a certificate may be valid from its issue time, in seconds (7 days, QG28).
pub const MAX_VALIDITY_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("certificate refused: {0}")]
    Refused(String),
}

/// A certificate binding a node key to one chain and one provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub genesis: [u8; 32],
    pub provider: [u8; 32],
    pub node_key: [u8; 32],
    pub purpose: String,
    pub issued_at: u64,
    pub not_after: u64,
    pub signature: [u8; 64],
}

/// The exact bytes the provider signs.
pub fn message(
    genesis: &[u8; 32],
    provider: &[u8; 32],
    node_key: &[u8; 32],
    purpose: &str,
    issued_at: u64,
    not_after: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN.len() + 96 + 1 + purpose.len() + 16);
    msg.extend_from_slice(DOMAIN.as_bytes());
    msg.extend_from_slice(genesis);
    msg.extend_from_slice(provider);
    msg.extend_from_slice(node_key);
    msg.push(purpose.len() as u8);
    msg.extend_from_slice(purpose.as_bytes());
    msg.extend_from_slice(&issued_at.to_be_bytes());
    msg.extend_from_slice(&not_after.to_be_bytes());
    msg
}

/// Issues a certificate for `node_key` under the provider account `provider`,
/// signed by the identity's present key (QG25): after a rotation the account stays
/// the same and the signature comes from the new key. It runs offline on the
/// provider's side; the key never leaves the Agent.
pub fn issue(
    identity: &Ed25519IdentityManager,
    provider: [u8; 32],
    genesis: [u8; 32],
    node_key: [u8; 32],
    issued_at: u64,
    not_after: u64,
) -> Result<Certificate, CertError> {
    if not_after <= issued_at {
        return Err(CertError::Refused(
            "not_after is not after issued_at".into(),
        ));
    }
    if not_after - issued_at > MAX_VALIDITY_SECS {
        return Err(CertError::Refused("valid for more than 7 days".into()));
    }
    let msg = message(
        &genesis, &provider, &node_key, PURPOSE, issued_at, not_after,
    );
    Ok(Certificate {
        genesis,
        provider,
        node_key,
        purpose: PURPOSE.to_string(),
        issued_at,
        not_after,
        signature: identity.sign_tls(&msg),
    })
}

/// Checks a certificate against the chain, the expected provider, the provider's
/// current key, and the clock. Mirrors `queuereplica.Verify` in Go.
pub fn verify(
    cert: &Certificate,
    genesis: &[u8; 32],
    provider: &[u8; 32],
    provider_key: &[u8; 32],
    now: u64,
) -> Result<(), CertError> {
    let refuse = |why: &str| Err(CertError::Refused(why.to_string()));
    if &cert.genesis != genesis {
        return refuse("another chain");
    }
    if &cert.provider != provider {
        return refuse("another provider");
    }
    if cert.purpose != PURPOSE {
        return refuse("purpose");
    }
    if cert.not_after <= cert.issued_at {
        return refuse("not_after is not after issued_at");
    }
    if cert.not_after - cert.issued_at > MAX_VALIDITY_SECS {
        return refuse("valid for more than 7 days");
    }
    if now < cert.issued_at {
        return refuse("not yet issued");
    }
    if now >= cert.not_after {
        return refuse("expired");
    }
    let key = VerifyingKey::from_bytes(provider_key)
        .map_err(|_| CertError::Refused("provider key is not a valid Ed25519 key".into()))?;
    let sig = ed25519_dalek::Signature::from_bytes(&cert.signature);
    let msg = message(
        &cert.genesis,
        &cert.provider,
        &cert.node_key,
        &cert.purpose,
        cert.issued_at,
        cert.not_after,
    );
    key.verify(&msg, &sig).map_err(|_| {
        CertError::Refused("signature does not verify under the provider's current key".into())
    })
}

/// The certificate file: the JSON the CLI writes and the node loads. Hex fields, so a
/// reviewer can read it. The Go loader reads the same keys (queuereplica.LoadCertificate).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CertificateFile {
    pub genesis: String,
    pub provider: String,
    pub node_key: String,
    pub purpose: String,
    pub issued_at: u64,
    pub not_after: u64,
    pub signature: String,
}

impl From<&Certificate> for CertificateFile {
    fn from(c: &Certificate) -> Self {
        CertificateFile {
            genesis: hex::encode(c.genesis),
            provider: hex::encode(c.provider),
            node_key: hex::encode(c.node_key),
            purpose: c.purpose.clone(),
            issued_at: c.issued_at,
            not_after: c.not_after,
            signature: hex::encode(c.signature),
        }
    }
}

/// Parses a certificate file back. A field of the wrong length is refused.
pub fn parse_file(file: &CertificateFile) -> Result<Certificate, CertError> {
    fn hex_n<const N: usize>(name: &str, s: &str) -> Result<[u8; N], CertError> {
        let b = hex::decode(s).map_err(|_| CertError::Refused(format!("{name} is not hex")))?;
        b.try_into()
            .map_err(|_| CertError::Refused(format!("{name} must be {N} bytes")))
    }
    Ok(Certificate {
        genesis: hex_n("genesis", &file.genesis)?,
        provider: hex_n("provider", &file.provider)?,
        node_key: hex_n("node_key", &file.node_key)?,
        purpose: file.purpose.clone(),
        issued_at: file.issued_at,
        not_after: file.not_after,
        signature: hex_n("signature", &file.signature)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    const FIXTURE: &str = include_str!("../testdata/replica-cert-vectors.json");

    fn hex32(s: &str) -> [u8; 32] {
        let b = hex::decode(s).expect("hex");
        b.try_into().expect("32 bytes")
    }

    /// The shared vector: the Rust message must match the Go one byte for byte, and
    /// the Go-signed signature must verify under the provider's public key.
    #[test]
    fn message_and_signature_match_the_shared_vector() {
        let file: serde_json::Value = serde_json::from_str(FIXTURE).expect("json");
        let cases = file["cases"].as_array().expect("cases");
        assert!(!cases.is_empty());
        for (i, v) in cases.iter().enumerate() {
            let genesis = hex32(v["Genesis"].as_str().unwrap());
            let provider = hex32(v["Provider"].as_str().unwrap());
            let node = hex32(v["NodeKey"].as_str().unwrap());
            let provider_pub = hex32(v["ProviderPub"].as_str().unwrap());
            let issued = v["IssuedAt"].as_u64().unwrap();
            let not_after = v["NotAfter"].as_u64().unwrap();
            let msg = message(&genesis, &provider, &node, PURPOSE, issued, not_after);
            assert_eq!(
                hex::encode(&msg),
                v["MessageHex"].as_str().unwrap(),
                "case {i}"
            );
            let sig: [u8; 64] = hex::decode(v["SignatureHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let cert = Certificate {
                genesis,
                provider,
                node_key: node,
                purpose: PURPOSE.into(),
                issued_at: issued,
                not_after,
                signature: sig,
            };
            verify(&cert, &genesis, &provider, &provider_pub, issued + 3600)
                .unwrap_or_else(|e| panic!("case {i}: {e}"));
        }
    }

    /// QG25: the account A is certified, and the present key B signs. The
    /// certificate verifies under (A, B), so a rotation keeps the account valid.
    #[test]
    fn issued_under_an_account_signed_by_the_present_key_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let identity = Ed25519IdentityManager::generate(dir.path().join("key")).unwrap();
        let key_b = SigningKey::from_bytes(&identity.ed25519_seed())
            .verifying_key()
            .to_bytes();
        let account_a = [0xaa; 32];
        let genesis = [0x67; 32];
        let node = [0x22; 32];
        let cert = issue(&identity, account_a, genesis, node, 1_000, 1_000 + 3600).unwrap();
        assert_eq!(
            cert.provider, account_a,
            "the certificate names the account"
        );
        verify(&cert, &genesis, &account_a, &key_b, 1_500)
            .expect("verifies under (account, present key)");
        let key_b_other = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(verify(&cert, &genesis, &account_a, &key_b_other, 1_500).is_err());
    }

    #[test]
    fn refuses_a_2_pow_55_validity_in_rust_too() {
        let file: serde_json::Value = serde_json::from_str(FIXTURE).expect("json");
        let v = &file["cases"][0];
        let genesis = hex32(v["Genesis"].as_str().unwrap());
        let provider = hex32(v["Provider"].as_str().unwrap());
        let node = hex32(v["NodeKey"].as_str().unwrap());
        let provider_pub = hex32(v["ProviderPub"].as_str().unwrap());
        let issued = v["IssuedAt"].as_u64().unwrap();
        let cert = Certificate {
            genesis,
            provider,
            node_key: node,
            purpose: PURPOSE.into(),
            issued_at: issued,
            not_after: issued + (1u64 << 55),
            signature: [0; 64],
        };
        assert!(verify(&cert, &genesis, &provider, &provider_pub, issued + 1).is_err());
    }

    /// The file round-trips, and a short field is refused.
    #[test]
    fn certificate_file_round_trips_and_refuses_a_short_field() {
        let file: serde_json::Value = serde_json::from_str(FIXTURE).expect("json");
        let v = &file["cases"][0];
        let cert = Certificate {
            genesis: hex32(v["Genesis"].as_str().unwrap()),
            provider: hex32(v["Provider"].as_str().unwrap()),
            node_key: hex32(v["NodeKey"].as_str().unwrap()),
            purpose: PURPOSE.into(),
            issued_at: v["IssuedAt"].as_u64().unwrap(),
            not_after: v["NotAfter"].as_u64().unwrap(),
            signature: hex::decode(v["SignatureHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        let json = serde_json::to_string(&CertificateFile::from(&cert)).unwrap();
        let back: CertificateFile = serde_json::from_str(&json).unwrap();
        assert_eq!(parse_file(&back).unwrap(), cert);
        let mut short = back.clone();
        short.node_key = "abcd".into();
        assert!(parse_file(&short).is_err());
    }

    #[test]
    fn refuses_a_rotated_key_an_expired_or_a_long_certificate() {
        let file: serde_json::Value = serde_json::from_str(FIXTURE).expect("json");
        let v = &file["cases"][0];
        let genesis = hex32(v["Genesis"].as_str().unwrap());
        let provider = hex32(v["Provider"].as_str().unwrap());
        let node = hex32(v["NodeKey"].as_str().unwrap());
        let provider_pub = hex32(v["ProviderPub"].as_str().unwrap());
        let issued = v["IssuedAt"].as_u64().unwrap();
        let not_after = v["NotAfter"].as_u64().unwrap();
        let sig: [u8; 64] = hex::decode(v["SignatureHex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let cert = Certificate {
            genesis,
            provider,
            node_key: node,
            purpose: PURPOSE.into(),
            issued_at: issued,
            not_after,
            signature: sig,
        };
        assert!(
            verify(&cert, &genesis, &provider, &provider_pub, not_after).is_err(),
            "expired"
        );
        let rotated = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(
            verify(&cert, &genesis, &provider, &rotated, issued + 1).is_err(),
            "rotated key"
        );
        let long = Certificate {
            not_after: issued + MAX_VALIDITY_SECS + 1,
            ..cert.clone()
        };
        assert!(
            verify(&long, &genesis, &provider, &provider_pub, issued + 1).is_err(),
            "too long"
        );
    }
}
