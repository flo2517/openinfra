//! The Agent's lease endpoint record (ADR-069 Amendment 5, section 3): the provider's signed
//! statement of where the container listens for a lease. Layout and vectors:
//! `control-plane/internal/gateway/leaserecord.go`, `testdata/lease-endpoint-record-v2.json`.
//!
//! Signed bytes, little-endian for every integer: domain + NUL; version (1, or 2 when the
//! container port is set); genesis (32); lease (u64); provider (32); port (u16); container port
//! (u16, version 2 only); key fingerprint (32); signed_at (u64); lifetime (u32); host:port length
//! (u32) and bytes. The Ed25519 signature by the provider key follows.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const DOMAIN: &[u8] = b"openinfra/ingress-endpoint/v1\0";
const VERSION_1: u8 = 1;
const VERSION_2: u8 = 2;
const SIGNATURE_LEN: usize = 64;
/// The largest signed part a record may have (leaseRecordSignedMaxSize in the Go package).
pub const MAX_SIGNED_LEN: usize = 219;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub genesis: [u8; 32],
    pub lease: u64,
    pub provider: [u8; 32],
    pub port: u16,
    /// The port the tenant declared inside the container (C). Zero means a version 1 record.
    pub container_port: u16,
    pub key_fingerprint: [u8; 32],
    pub signed_at: u64,
    pub lifetime: u32,
    pub host_port: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LeaseRecordError {
    #[error("the record is truncated or has bytes after its end")]
    Shape,
    #[error("the record's domain or version is not one the Agent reads")]
    Version,
    #[error("a version 2 record names no container port")]
    ZeroContainerPort,
    #[error("the record is longer than the signed part allows")]
    TooLong,
    #[error("the provider key is not a valid Ed25519 key")]
    BadKey,
    #[error("the signature does not verify under the provider key")]
    BadSignature,
}

impl LeaseRecord {
    /// The bytes that are signed. A container port of zero writes a version 1 record.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(MAX_SIGNED_LEN);
        b.extend_from_slice(DOMAIN);
        if self.container_port != 0 {
            b.push(VERSION_2);
        } else {
            b.push(VERSION_1);
        }
        b.extend_from_slice(&self.genesis);
        b.extend_from_slice(&self.lease.to_le_bytes());
        b.extend_from_slice(&self.provider);
        b.extend_from_slice(&self.port.to_le_bytes());
        if self.container_port != 0 {
            b.extend_from_slice(&self.container_port.to_le_bytes());
        }
        b.extend_from_slice(&self.key_fingerprint);
        b.extend_from_slice(&self.signed_at.to_le_bytes());
        b.extend_from_slice(&self.lifetime.to_le_bytes());
        b.extend_from_slice(&(self.host_port.len() as u32).to_le_bytes());
        b.extend_from_slice(self.host_port.as_bytes());
        b
    }

    /// The wire form: the signed bytes and the provider's signature over them.
    pub fn sign(&self, seed: &[u8; 32]) -> Result<Vec<u8>, LeaseRecordError> {
        let signed = self.signed_bytes();
        if signed.len() > MAX_SIGNED_LEN {
            return Err(LeaseRecordError::TooLong);
        }
        let sig = SigningKey::from_bytes(seed).sign(&signed);
        let mut wire = signed;
        wire.extend_from_slice(&sig.to_bytes());
        Ok(wire)
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LeaseRecordError> {
        if self.b.len() < n {
            return Err(LeaseRecordError::Shape);
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], LeaseRecordError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
}

/// Reads a record and checks its signature under the provider's public key. Refuses a version 2
/// record with no container port, a version 1 record with bytes it does not use, and any trailing
/// bytes after the signature.
pub fn parse_and_verify(
    wire: &[u8],
    provider_public: &[u8; 32],
) -> Result<LeaseRecord, LeaseRecordError> {
    if wire.len() < SIGNATURE_LEN || wire.len() > MAX_SIGNED_LEN + SIGNATURE_LEN {
        return Err(LeaseRecordError::Shape);
    }
    let (signed, sig) = wire.split_at(wire.len() - SIGNATURE_LEN);
    let mut r = Reader { b: signed };
    if r.take(DOMAIN.len())? != DOMAIN {
        return Err(LeaseRecordError::Version);
    }
    let version = r.take(1)?[0];
    let genesis = r.array::<32>()?;
    let lease = u64::from_le_bytes(r.array::<8>()?);
    let provider = r.array::<32>()?;
    let port = u16::from_le_bytes(r.array::<2>()?);
    let container_port = match version {
        VERSION_1 => 0,
        VERSION_2 => {
            let c = u16::from_le_bytes(r.array::<2>()?);
            if c == 0 {
                return Err(LeaseRecordError::ZeroContainerPort);
            }
            c
        }
        _ => return Err(LeaseRecordError::Version),
    };
    let key_fingerprint = r.array::<32>()?;
    let signed_at = u64::from_le_bytes(r.array::<8>()?);
    let lifetime = u32::from_le_bytes(r.array::<4>()?);
    let hp_len = u32::from_le_bytes(r.array::<4>()?) as usize;
    let host_port =
        String::from_utf8(r.take(hp_len)?.to_vec()).map_err(|_| LeaseRecordError::Shape)?;
    if !r.b.is_empty() {
        return Err(LeaseRecordError::Shape);
    }
    let key = VerifyingKey::from_bytes(provider_public).map_err(|_| LeaseRecordError::BadKey)?;
    key.verify(
        signed,
        &Signature::from_slice(sig).map_err(|_| LeaseRecordError::BadSignature)?,
    )
    .map_err(|_| LeaseRecordError::BadSignature)?;
    Ok(LeaseRecord {
        genesis,
        lease,
        provider,
        port,
        container_port,
        key_fingerprint,
        signed_at,
        lifetime,
        host_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/lease-endpoint-record-go.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn bytes(v: &serde_json::Value, key: &str) -> Vec<u8> {
        hex::decode(v[key].as_str().unwrap()).unwrap()
    }

    fn arr32(v: &serde_json::Value, key: &str) -> [u8; 32] {
        bytes(v, key).try_into().unwrap()
    }

    fn record(v: &serde_json::Value) -> LeaseRecord {
        LeaseRecord {
            genesis: arr32(v, "genesis_hex"),
            lease: v["lease_id"].as_u64().unwrap(),
            provider: arr32(v, "provider_hex"),
            port: v["port"].as_u64().unwrap() as u16,
            container_port: v["container_port"].as_u64().unwrap() as u16,
            key_fingerprint: arr32(v, "key_fingerprint_hex"),
            signed_at: v["signed_at"].as_u64().unwrap(),
            lifetime: v["lifetime"].as_u64().unwrap() as u32,
            host_port: v["host_port"].as_str().unwrap().to_string(),
        }
    }

    fn public_of(seed: &[u8; 32]) -> [u8; 32] {
        SigningKey::from_bytes(seed).verifying_key().to_bytes()
    }

    #[test]
    fn the_vector_record_is_written_byte_for_byte() {
        let v = vector();
        let seed = arr32(&v, "seed_hex");
        let wire = record(&v).sign(&seed).unwrap();
        assert_eq!(
            wire,
            bytes(&v, "wire_hex"),
            "the record is the gateway's byte for byte"
        );
    }

    #[test]
    fn the_vector_record_verifies_and_reads_back() {
        let v = vector();
        let seed = arr32(&v, "seed_hex");
        let got = parse_and_verify(&bytes(&v, "wire_hex"), &public_of(&seed)).unwrap();
        assert_eq!(got, record(&v));
    }

    #[test]
    fn the_listed_refusals_are_refused() {
        let v = vector();
        let seed = arr32(&v, "seed_hex");
        let public = public_of(&seed);
        for case in v["refusals"].as_array().unwrap() {
            let wire = hex::decode(case["wire_hex"].as_str().unwrap()).unwrap();
            let got = parse_and_verify(&wire, &public);
            assert!(got.is_err(), "refusal '{}' was read", case["name"]);
        }
    }

    #[test]
    fn a_record_under_another_key_is_refused() {
        let v = vector();
        let other = public_of(&[9u8; 32]);
        assert_eq!(
            parse_and_verify(&bytes(&v, "wire_hex"), &other),
            Err(LeaseRecordError::BadSignature)
        );
    }
}
