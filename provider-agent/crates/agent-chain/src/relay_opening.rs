//! The Agent's check of the gateway's opening on the public port (ADR-069 Amendment 5, section 3).
//!
//! The gateway sends a 73-byte head (kind 0x02, lease, gateway account, digest), reads the
//! Agent's 32-byte nonce, and answers with its transport key's signature over the preamble. The
//! digest is SHA-256 of the declaration's payload bytes as the Agent opened them, never of JSON.
//! Layout and vector: `control-plane/internal/gateway/opening.go`, `testdata/ingress-opening-v1.json`.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub const OPENING_KIND: u8 = 0x02;
pub const OPENING_HEAD_LEN: usize = 1 + 8 + 32 + 32;
const DOMAIN: &[u8] = b"openinfra/ingress-preamble/v1\0";
const HOST_PORT_MAX: usize = 64;

/// The fields of the head the Agent needs before it can check the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningHead {
    pub lease: u64,
    pub gateway: [u8; 32],
    pub digest: [u8; 32],
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpeningError {
    #[error("the opening head is not 73 bytes of kind 2")]
    BadHead,
    #[error("the host:port is empty, too long or not printable ASCII")]
    BadHostPort,
    #[error("the container port is zero")]
    ZeroContainerPort,
    #[error("the transport key is not a valid Ed25519 key")]
    BadKey,
    #[error("the payload does not hash to the opening's digest")]
    DigestMismatch,
    #[error("the signature does not verify under the transport key")]
    BadSignature,
}

/// SHA-256 of the declaration's payload bytes, as opened.
pub fn payload_digest(payload: &[u8]) -> [u8; 32] {
    Sha256::digest(payload).into()
}

pub fn parse_head(head: &[u8]) -> Result<OpeningHead, OpeningError> {
    if head.len() != OPENING_HEAD_LEN || head[0] != OPENING_KIND {
        return Err(OpeningError::BadHead);
    }
    Ok(OpeningHead {
        lease: u64::from_le_bytes(head[1..9].try_into().expect("8 bytes")),
        gateway: head[9..41].try_into().expect("32 bytes"),
        digest: head[41..73].try_into().expect("32 bytes"),
    })
}

/// The preamble the gateway signs. All integers little-endian.
#[allow(clippy::too_many_arguments)]
pub fn preamble(
    genesis: &[u8; 32],
    gateway: &[u8; 32],
    provider: &[u8; 32],
    lease: u64,
    host_port: &str,
    container_port: u16,
    digest: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<Vec<u8>, OpeningError> {
    let hp = host_port.as_bytes();
    if hp.is_empty() || hp.len() > HOST_PORT_MAX || hp.iter().any(|&c| c <= b' ' || c >= 0x7f) {
        return Err(OpeningError::BadHostPort);
    }
    if container_port == 0 {
        return Err(OpeningError::ZeroContainerPort);
    }
    let mut b = Vec::with_capacity(DOMAIN.len() + 96 + 8 + 2 + HOST_PORT_MAX + 2 + 64);
    b.extend_from_slice(DOMAIN);
    b.extend_from_slice(genesis);
    b.extend_from_slice(gateway);
    b.extend_from_slice(provider);
    b.extend_from_slice(&lease.to_le_bytes());
    b.extend_from_slice(&(hp.len() as u16).to_le_bytes());
    b.extend_from_slice(hp);
    b.extend_from_slice(&container_port.to_le_bytes());
    b.extend_from_slice(digest);
    b.extend_from_slice(nonce);
    Ok(b)
}

/// Checks the gateway's opening: the digest must be SHA-256 of the opened payload, and the
/// signature must verify under the gateway's transport key, which the caller reads from the
/// registry (the head names the gateway's account, never a key to verify with).
#[allow(clippy::too_many_arguments)]
pub fn verify(
    transport_public: &[u8; 32],
    genesis: &[u8; 32],
    provider: &[u8; 32],
    head: &[u8],
    host_port: &str,
    container_port: u16,
    nonce: &[u8; 32],
    payload: &[u8],
    signature: &[u8; 64],
) -> Result<OpeningHead, OpeningError> {
    let h = parse_head(head)?;
    if payload_digest(payload) != h.digest {
        return Err(OpeningError::DigestMismatch);
    }
    let msg = preamble(
        genesis,
        &h.gateway,
        provider,
        h.lease,
        host_port,
        container_port,
        &h.digest,
        nonce,
    )?;
    let key = VerifyingKey::from_bytes(transport_public).map_err(|_| OpeningError::BadKey)?;
    key.verify(&msg, &Signature::from_bytes(signature))
        .map_err(|_| OpeningError::BadSignature)?;
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/ingress-opening-go.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn bytes(v: &serde_json::Value, key: &str) -> Vec<u8> {
        hex::decode(v[key].as_str().unwrap()).unwrap()
    }

    fn arr32(v: &serde_json::Value, key: &str) -> [u8; 32] {
        bytes(v, key).try_into().unwrap()
    }

    struct Case {
        payload: Vec<u8>,
        head: Vec<u8>,
        genesis: [u8; 32],
        provider: [u8; 32],
        transport: [u8; 32],
        nonce: [u8; 32],
        sig: [u8; 64],
        host_port: String,
        container_port: u16,
        msg: Vec<u8>,
    }

    fn case() -> Case {
        let v = vector();
        Case {
            payload: bytes(&v, "payload_hex"),
            head: bytes(&v, "opening_hex"),
            genesis: arr32(&v, "genesis_hex"),
            provider: arr32(&v, "provider_hex"),
            transport: arr32(&v, "transport_public_hex"),
            nonce: arr32(&v, "nonce_hex"),
            sig: bytes(&v, "signature_hex").try_into().unwrap(),
            host_port: v["host_port"].as_str().unwrap().to_string(),
            container_port: v["container_port"].as_u64().unwrap() as u16,
            msg: bytes(&v, "message_hex"),
        }
    }

    #[test]
    fn the_vector_digest_and_preamble_match_the_gateway() {
        let c = case();
        let v = vector();
        assert_eq!(payload_digest(&c.payload), arr32(&v, "digest_hex"));
        let h = parse_head(&c.head).unwrap();
        assert_eq!(h.lease, v["lease"].as_u64().unwrap());
        assert_eq!(h.gateway, arr32(&v, "gateway_account_hex"));
        let msg = preamble(
            &c.genesis,
            &h.gateway,
            &c.provider,
            h.lease,
            &c.host_port,
            c.container_port,
            &h.digest,
            &c.nonce,
        )
        .unwrap();
        assert_eq!(msg, c.msg, "the preamble is byte for byte the gateway's");
    }

    #[test]
    fn the_vector_opening_verifies_under_the_transport_key() {
        let c = case();
        let h = verify(
            &c.transport,
            &c.genesis,
            &c.provider,
            &c.head,
            &c.host_port,
            c.container_port,
            &c.nonce,
            &c.payload,
            &c.sig,
        );
        assert!(h.is_ok(), "{h:?}");
    }

    #[test]
    fn a_changed_payload_host_or_port_is_refused() {
        let c = case();
        let mut p = c.payload.clone();
        *p.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify(
                &c.transport,
                &c.genesis,
                &c.provider,
                &c.head,
                &c.host_port,
                c.container_port,
                &c.nonce,
                &p,
                &c.sig
            ),
            Err(OpeningError::DigestMismatch)
        );
        assert_eq!(
            verify(
                &c.transport,
                &c.genesis,
                &c.provider,
                &c.head,
                "203.0.113.8:20443",
                c.container_port,
                &c.nonce,
                &c.payload,
                &c.sig
            ),
            Err(OpeningError::BadSignature)
        );
        assert_eq!(
            verify(
                &c.transport,
                &c.genesis,
                &c.provider,
                &c.head,
                &c.host_port,
                80,
                &c.nonce,
                &c.payload,
                &c.sig
            ),
            Err(OpeningError::BadSignature)
        );
        assert_eq!(
            verify(
                &c.transport,
                &c.genesis,
                &c.provider,
                &c.head,
                &c.host_port,
                0,
                &c.nonce,
                &c.payload,
                &c.sig
            ),
            Err(OpeningError::ZeroContainerPort)
        );
    }

    #[test]
    fn a_head_of_the_wrong_kind_or_size_is_refused() {
        let c = case();
        let mut k = c.head.clone();
        k[0] = 0x01;
        assert_eq!(parse_head(&k), Err(OpeningError::BadHead));
        assert_eq!(parse_head(&c.head[..72]), Err(OpeningError::BadHead));
    }
}
