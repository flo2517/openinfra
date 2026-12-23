//! Endpoint record, ADR-013 amendment §2: an Agent's address and TLS key pin,
//! signed with the Agent's own Ed25519 key, so a validator can find a provider
//! without the Control Plane. The record is never trusted for its contents
//! until its signature verifies against the provider's registered key (read
//! from finalized chain state by the caller).
//!
//! Wire layout, big-endian. The signature covers `RECORD_DOMAIN || body`:
//!
//! ```text
//! body = format_version u32 (= 1)
//!      || chain_genesis [32]
//!      || provider_public_key [32]
//!      || signed_at u64 (unix seconds)
//!      || endpoint_len u32 || endpoint (UTF-8, 1..=256 bytes)
//!      || ingress_kbps u64 || egress_kbps u64
//!      || key_pin [32]   (sha256 of the Agent's TLS public key, SPKI)
//! wire = body || signature [64]
//! ```
//!
//! Ordering is by `signed_at` alone; there is no counter (ADR-013 amendment).
//! Version 1 is Ed25519 only.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Domain separator for the record signature. Changing it invalidates every
/// record, so it is pinned by the committed vector in `testdata/`.
pub const RECORD_DOMAIN: &[u8] = b"openinfra-endpoint-record-v1\0";
pub const RECORD_FORMAT_VERSION: u32 = 1;
pub const MAX_ENDPOINT_BYTES: usize = 256;
pub const MAX_RECORD_BYTES: usize = 1024;
/// A record is valid for at most one day from `signed_at`.
pub const MAX_LIFETIME_SECS: u64 = 86_400;
/// A `signed_at` further than this in the future is refused (clock tolerance).
pub const MAX_FUTURE_SKEW_SECS: u64 = 60;

const SIGNATURE_LEN: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordError {
    #[error("the record is {0} bytes; the bound is {MAX_RECORD_BYTES}")]
    TooLarge(usize),
    #[error("the record is truncated or has trailing bytes")]
    Malformed,
    #[error("format version {0} is not supported")]
    UnsupportedVersion(u32),
    #[error("the record belongs to another chain")]
    WrongChain,
    #[error("the endpoint is empty, too long, or not printable ASCII")]
    BadEndpoint,
    #[error("the provider public key is not a valid Ed25519 key")]
    BadKey,
    #[error("the signature does not verify against the provider's key")]
    BadSignature,
    #[error("signed_at is more than {MAX_FUTURE_SKEW_SECS} s in the future")]
    FromTheFuture,
    #[error("the record has expired (valid at most {MAX_LIFETIME_SECS} s after signed_at)")]
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointRecord {
    pub chain_genesis: [u8; 32],
    pub provider_public_key: [u8; 32],
    pub signed_at: u64,
    pub endpoint: String,
    pub ingress_kbps: u64,
    pub egress_kbps: u64,
    pub key_pin: [u8; 32],
}

impl EndpointRecord {
    /// The signed body: everything after the domain separator, before the
    /// signature.
    pub fn body(&self) -> Result<Vec<u8>, RecordError> {
        validate_endpoint(&self.endpoint)?;
        let mut body = Vec::with_capacity(160 + self.endpoint.len());
        body.extend_from_slice(&RECORD_FORMAT_VERSION.to_be_bytes());
        body.extend_from_slice(&self.chain_genesis);
        body.extend_from_slice(&self.provider_public_key);
        body.extend_from_slice(&self.signed_at.to_be_bytes());
        body.extend_from_slice(&(self.endpoint.len() as u32).to_be_bytes());
        body.extend_from_slice(self.endpoint.as_bytes());
        body.extend_from_slice(&self.ingress_kbps.to_be_bytes());
        body.extend_from_slice(&self.egress_kbps.to_be_bytes());
        body.extend_from_slice(&self.key_pin);
        Ok(body)
    }

    /// The wire form, signed with the provider's key. The caller must sign
    /// with the key whose public half is `provider_public_key`.
    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>, RecordError> {
        let body = self.body()?;
        if key.verifying_key().to_bytes() != self.provider_public_key {
            return Err(RecordError::BadKey);
        }
        let mut message = RECORD_DOMAIN.to_vec();
        message.extend_from_slice(&body);
        let signature = key.sign(&message);
        let mut wire = body;
        wire.extend_from_slice(&signature.to_bytes());
        if wire.len() > MAX_RECORD_BYTES {
            return Err(RecordError::TooLarge(wire.len()));
        }
        Ok(wire)
    }

    /// Parses and verifies a wire record. Checks, in order: size, layout,
    /// format version, chain genesis, endpoint, key, signature, then the time
    /// window against `now` (unix seconds). Registration of the key is the
    /// caller's check against finalized chain state.
    pub fn verify(wire: &[u8], chain_genesis: [u8; 32], now: u64) -> Result<Self, RecordError> {
        if wire.len() > MAX_RECORD_BYTES {
            return Err(RecordError::TooLarge(wire.len()));
        }
        if wire.len() < SIGNATURE_LEN {
            return Err(RecordError::Malformed);
        }
        let (body, sig_bytes) = wire.split_at(wire.len() - SIGNATURE_LEN);
        let mut cursor = Cursor { bytes: body, at: 0 };
        let version = cursor.u32()?;
        if version != RECORD_FORMAT_VERSION {
            return Err(RecordError::UnsupportedVersion(version));
        }
        let genesis = cursor.array32()?;
        let provider_public_key = cursor.array32()?;
        let signed_at = cursor.u64()?;
        let endpoint_len = cursor.u32()? as usize;
        let endpoint_bytes = cursor.take(endpoint_len)?;
        let ingress_kbps = cursor.u64()?;
        let egress_kbps = cursor.u64()?;
        let key_pin = cursor.array32()?;
        if cursor.at != body.len() {
            return Err(RecordError::Malformed);
        }
        if genesis != chain_genesis {
            return Err(RecordError::WrongChain);
        }
        let endpoint = std::str::from_utf8(endpoint_bytes)
            .map_err(|_| RecordError::BadEndpoint)?
            .to_string();
        validate_endpoint(&endpoint)?;
        let key =
            VerifyingKey::from_bytes(&provider_public_key).map_err(|_| RecordError::BadKey)?;
        let mut message = RECORD_DOMAIN.to_vec();
        message.extend_from_slice(body);
        let signature = Signature::from_slice(sig_bytes).map_err(|_| RecordError::BadSignature)?;
        key.verify(&message, &signature)
            .map_err(|_| RecordError::BadSignature)?;
        if signed_at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Err(RecordError::FromTheFuture);
        }
        if now.saturating_sub(signed_at) > MAX_LIFETIME_SECS {
            return Err(RecordError::Expired);
        }
        Ok(Self {
            chain_genesis: genesis,
            provider_public_key,
            signed_at,
            endpoint,
            ingress_kbps,
            egress_kbps,
            key_pin,
        })
    }
}

fn validate_endpoint(endpoint: &str) -> Result<(), RecordError> {
    if endpoint.is_empty()
        || endpoint.len() > MAX_ENDPOINT_BYTES
        || !endpoint.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(RecordError::BadEndpoint);
    }
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], RecordError> {
        let end = self.at.checked_add(len).ok_or(RecordError::Malformed)?;
        let slice = self.bytes.get(self.at..end).ok_or(RecordError::Malformed)?;
        self.at = end;
        Ok(slice)
    }
    fn u32(&mut self) -> Result<u32, RecordError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| RecordError::Malformed)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, RecordError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| RecordError::Malformed)?,
        ))
    }
    fn array32(&mut self) -> Result<[u8; 32], RecordError> {
        self.take(32)?
            .try_into()
            .map_err(|_| RecordError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [0x47; 32];
    const NOW: u64 = 1_800_000_000;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn record(key: &SigningKey) -> EndpointRecord {
        EndpointRecord {
            chain_genesis: GENESIS,
            provider_public_key: key.verifying_key().to_bytes(),
            signed_at: NOW - 10,
            endpoint: "203.0.113.7:7443".to_string(),
            ingress_kbps: 1_000_000,
            egress_kbps: 500_000,
            key_pin: [0x9c; 32],
        }
    }

    #[test]
    fn a_signed_record_round_trips() {
        let k = key(1);
        let wire = record(&k).sign(&k).unwrap();
        assert_eq!(
            EndpointRecord::verify(&wire, GENESIS, NOW).unwrap(),
            record(&k)
        );
    }

    #[test]
    fn a_changed_endpoint_fails_the_signature() {
        let k = key(1);
        let mut wire = record(&k).sign(&k).unwrap();
        wire[4 + 32 + 32 + 8 + 4] ^= 0x01;
        assert_eq!(
            EndpointRecord::verify(&wire, GENESIS, NOW),
            Err(RecordError::BadSignature)
        );
    }

    #[test]
    fn another_chain_is_refused() {
        let k = key(1);
        let wire = record(&k).sign(&k).unwrap();
        assert_eq!(
            EndpointRecord::verify(&wire, [0x01; 32], NOW),
            Err(RecordError::WrongChain)
        );
    }

    #[test]
    fn a_record_signed_by_another_key_is_refused() {
        let owner = key(1);
        let other = key(2);
        let mut rec = record(&owner);
        rec.provider_public_key = owner.verifying_key().to_bytes();
        // Signing with another key is refused before any bytes leave the signer.
        assert_eq!(rec.sign(&other), Err(RecordError::BadKey));
    }

    #[test]
    fn a_future_signed_at_is_refused_beyond_the_skew() {
        let k = key(1);
        let mut rec = record(&k);
        rec.signed_at = NOW + MAX_FUTURE_SKEW_SECS + 1;
        let wire = rec.sign(&k).unwrap();
        assert_eq!(
            EndpointRecord::verify(&wire, GENESIS, NOW),
            Err(RecordError::FromTheFuture)
        );
        rec.signed_at = NOW + MAX_FUTURE_SKEW_SECS;
        let wire = rec.sign(&k).unwrap();
        assert!(EndpointRecord::verify(&wire, GENESIS, NOW).is_ok());
    }

    #[test]
    fn a_record_expires_one_day_after_signing() {
        let k = key(1);
        let wire = record(&k).sign(&k).unwrap();
        assert!(EndpointRecord::verify(&wire, GENESIS, NOW - 10 + MAX_LIFETIME_SECS).is_ok());
        assert_eq!(
            EndpointRecord::verify(&wire, GENESIS, NOW - 10 + MAX_LIFETIME_SECS + 1),
            Err(RecordError::Expired)
        );
    }

    #[test]
    fn an_unknown_format_version_is_refused() {
        let k = key(1);
        let mut wire = record(&k).sign(&k).unwrap();
        wire[..4].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            EndpointRecord::verify(&wire, GENESIS, NOW),
            Err(RecordError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn a_truncated_record_is_refused() {
        let k = key(1);
        let wire = record(&k).sign(&k).unwrap();
        assert!(EndpointRecord::verify(&wire[..wire.len() - 1], GENESIS, NOW).is_err());
        assert_eq!(
            EndpointRecord::verify(&wire[..10], GENESIS, NOW),
            Err(RecordError::Malformed)
        );
    }

    #[test]
    fn an_oversize_record_is_refused_before_parsing() {
        assert_eq!(
            EndpointRecord::verify(&vec![0u8; MAX_RECORD_BYTES + 1], GENESIS, NOW),
            Err(RecordError::TooLarge(MAX_RECORD_BYTES + 1))
        );
    }

    #[test]
    fn an_endpoint_outside_the_grammar_is_refused() {
        let k = key(1);
        for bad in [
            "",
            "has space:1",
            "tab\there:1",
            &"x".repeat(MAX_ENDPOINT_BYTES + 1),
        ] {
            let mut rec = record(&k);
            rec.endpoint = bad.to_string();
            assert_eq!(
                rec.sign(&k),
                Err(RecordError::BadEndpoint),
                "endpoint {bad:?}"
            );
        }
    }

    #[test]
    fn the_committed_vector_still_verifies() {
        // testdata/endpoint_record_v1.hex: the record for key seed 7 and the
        // fixed fields of `record`, signed by this code. A change to the
        // format or to the domain makes this fail on purpose.
        let hex = include_str!("../testdata/endpoint_record_v1.hex").trim();
        let wire: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect();
        let k = key(7);
        assert_eq!(wire, record(&k).sign(&k).unwrap());
        assert!(EndpointRecord::verify(&wire, GENESIS, NOW).is_ok());
    }
}
