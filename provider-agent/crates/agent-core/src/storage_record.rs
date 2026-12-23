//! Storage node record, ADR-068 Amendment 3: the address at which this provider
//! serves storage, signed with its present key, so that a tenant can find the
//! node without being told. A record proves only who wrote it; the reader
//! checks the key and the provider's status in finalized state.
//!
//! Wire layout, big-endian. The signature covers `STORAGE_RECORD_DOMAIN || body`:
//!
//! ```text
//! body = format_version u32 (= 1)
//!      || chain_genesis [32]
//!      || provider_account [32]
//!      || provider_public_key [32]
//!      || signed_at u64 (unix seconds)
//!      || address_len u32 || address (printable ASCII, 1..=256 bytes)
//! wire = body || signature [64]
//! ```

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Domain separator for the record signature. Changing it invalidates every
/// record, so it is pinned by the vector shared with the Go side.
pub const STORAGE_RECORD_DOMAIN: &[u8] = b"openinfra-storage-record-v1\0";
pub const STORAGE_RECORD_FORMAT_VERSION: u32 = 1;
pub const MAX_ADDRESS_BYTES: usize = 256;
pub const MAX_STORAGE_RECORD_BYTES: usize = 1024;
/// A record is valid for at most one day from `signed_at`.
pub const MAX_LIFETIME_SECS: u64 = 86_400;
/// A `signed_at` further than this in the future is refused (clock tolerance).
pub const MAX_FUTURE_SKEW_SECS: u64 = 60;

/// The fields before the address.
const HEADER_LEN: usize = 4 + 32 + 32 + 32 + 8 + 4;
const SIGNATURE_LEN: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StorageRecordError {
    #[error("the record is {0} bytes; the bound is {MAX_STORAGE_RECORD_BYTES}")]
    TooLarge(usize),
    #[error("the record is truncated or has trailing bytes")]
    Malformed,
    #[error("format version {0} is not supported")]
    UnsupportedVersion(u32),
    #[error("the record belongs to another chain")]
    WrongChain,
    #[error("the address is empty, too long, or not printable ASCII")]
    BadAddress,
    #[error("the signature does not verify against the record's key")]
    BadSignature,
    #[error("signed_at is more than {MAX_FUTURE_SKEW_SECS} s in the future")]
    FromTheFuture,
    #[error("the record has expired (valid at most {MAX_LIFETIME_SECS} s after signed_at)")]
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRecord {
    pub chain_genesis: [u8; 32],
    pub provider_account: [u8; 32],
    /// The key the account signs with now (ADR-049 Amendment 6).
    pub provider_public_key: [u8; 32],
    pub signed_at: u64,
    pub address: String,
}

impl StorageRecord {
    fn body(&self) -> Result<Vec<u8>, StorageRecordError> {
        validate_address(self.address.as_bytes())?;
        let mut body = Vec::with_capacity(HEADER_LEN + self.address.len());
        body.extend_from_slice(&STORAGE_RECORD_FORMAT_VERSION.to_be_bytes());
        body.extend_from_slice(&self.chain_genesis);
        body.extend_from_slice(&self.provider_account);
        body.extend_from_slice(&self.provider_public_key);
        body.extend_from_slice(&self.signed_at.to_be_bytes());
        // At most MAX_ADDRESS_BYTES, checked above.
        body.extend_from_slice(&(self.address.len() as u32).to_be_bytes());
        body.extend_from_slice(self.address.as_bytes());
        Ok(body)
    }

    /// The wire form, signed with the private half of `provider_public_key`.
    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>, StorageRecordError> {
        if key.verifying_key().to_bytes() != self.provider_public_key {
            return Err(StorageRecordError::BadSignature);
        }
        let mut wire = self.body()?;
        let mut message = STORAGE_RECORD_DOMAIN.to_vec();
        message.extend_from_slice(&wire);
        wire.extend_from_slice(&key.sign(&message).to_bytes());
        Ok(wire)
    }

    /// Parses and verifies a wire record, in the same order as the Go side:
    /// size, layout, version, chain genesis, address, signature, then the time
    /// window against `now` (unix seconds).
    pub fn verify(
        wire: &[u8],
        chain_genesis: [u8; 32],
        now: u64,
    ) -> Result<Self, StorageRecordError> {
        use StorageRecordError as E;
        if wire.len() > MAX_STORAGE_RECORD_BYTES {
            return Err(E::TooLarge(wire.len()));
        }
        if wire.len() < HEADER_LEN + SIGNATURE_LEN {
            return Err(E::Malformed);
        }
        let (body, signature) = wire.split_at(wire.len() - SIGNATURE_LEN);
        let (version, rest) = body.split_first_chunk::<4>().ok_or(E::Malformed)?;
        let version = u32::from_be_bytes(*version);
        if version != STORAGE_RECORD_FORMAT_VERSION {
            return Err(E::UnsupportedVersion(version));
        }
        let (genesis, rest) = rest.split_first_chunk::<32>().ok_or(E::Malformed)?;
        let (account, rest) = rest.split_first_chunk::<32>().ok_or(E::Malformed)?;
        let (public_key, rest) = rest.split_first_chunk::<32>().ok_or(E::Malformed)?;
        let (signed_at, rest) = rest.split_first_chunk::<8>().ok_or(E::Malformed)?;
        let (length, address) = rest.split_first_chunk::<4>().ok_or(E::Malformed)?;
        if usize::try_from(u32::from_be_bytes(*length)) != Ok(address.len()) {
            return Err(E::Malformed);
        }
        if *genesis != chain_genesis {
            return Err(E::WrongChain);
        }
        validate_address(address)?;
        let key = VerifyingKey::from_bytes(public_key).map_err(|_| E::BadSignature)?;
        let mut message = STORAGE_RECORD_DOMAIN.to_vec();
        message.extend_from_slice(body);
        let signature = Signature::from_slice(signature).map_err(|_| E::BadSignature)?;
        key.verify(&message, &signature)
            .map_err(|_| E::BadSignature)?;
        let signed_at = u64::from_be_bytes(*signed_at);
        if signed_at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Err(E::FromTheFuture);
        }
        if now.saturating_sub(signed_at) > MAX_LIFETIME_SECS {
            return Err(E::Expired);
        }
        Ok(Self {
            chain_genesis: *genesis,
            provider_account: *account,
            provider_public_key: *public_key,
            signed_at,
            // Printable ASCII, checked above.
            address: String::from_utf8_lossy(address).into_owned(),
        })
    }
}

fn validate_address(address: &[u8]) -> Result<(), StorageRecordError> {
    if address.is_empty()
        || address.len() > MAX_ADDRESS_BYTES
        || !address.iter().all(|b| (0x21..=0x7e).contains(b))
    {
        return Err(StorageRecordError::BadAddress);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [0x47; 32];
    const NOW: u64 = 1_800_000_000;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn record() -> StorageRecord {
        StorageRecord {
            chain_genesis: GENESIS,
            provider_account: [0xac; 32],
            provider_public_key: key().verifying_key().to_bytes(),
            signed_at: NOW - 10,
            address: "203.0.113.7:50060".to_string(),
        }
    }

    /// The Go side checks the same file (internal/storagerecord).
    #[test]
    fn the_shared_vector_is_what_is_signed_here() {
        let committed =
            include_str!("../../../../control-plane/internal/storagerecord/testdata/record-v1.hex");
        let wire = record().sign(&key()).unwrap();
        let hex: String = wire.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, committed.trim());
        assert_eq!(StorageRecord::verify(&wire, GENESIS, NOW), Ok(record()));
    }

    #[test]
    fn verify_refuses_what_the_go_side_refuses() {
        use StorageRecordError as E;
        let wire = record().sign(&key()).unwrap();
        let changed = |at: usize| {
            let mut out = wire.clone();
            out[at] ^= 1;
            out
        };
        let start = NOW - 10;
        for (name, bytes, now, want) in [
            (
                "too large",
                vec![0; MAX_STORAGE_RECORD_BYTES + 1],
                NOW,
                E::TooLarge(MAX_STORAGE_RECORD_BYTES + 1),
            ),
            (
                "truncated",
                wire[..wire.len() - 1].to_vec(),
                NOW,
                E::Malformed,
            ),
            (
                "trailing byte",
                [wire.clone(), vec![0]].concat(),
                NOW,
                E::Malformed,
            ),
            ("short", wire[..80].to_vec(), NOW, E::Malformed),
            ("version", changed(3), NOW, E::UnsupportedVersion(0)),
            ("chain", changed(4), NOW, E::WrongChain),
            ("another account", changed(36), NOW, E::BadSignature),
            ("another address", changed(HEADER_LEN), NOW, E::BadSignature),
            ("signature", changed(wire.len() - 1), NOW, E::BadSignature),
            (
                "future",
                wire.clone(),
                start - MAX_FUTURE_SKEW_SECS - 1,
                E::FromTheFuture,
            ),
            (
                "expired",
                wire.clone(),
                start + MAX_LIFETIME_SECS + 1,
                E::Expired,
            ),
        ] {
            assert_eq!(
                StorageRecord::verify(&bytes, GENESIS, now),
                Err(want),
                "{name}"
            );
        }
        for now in [start - MAX_FUTURE_SKEW_SECS, start + MAX_LIFETIME_SECS] {
            assert!(StorageRecord::verify(&wire, GENESIS, now).is_ok(), "{now}");
        }
    }

    #[test]
    fn sign_refuses_another_key_and_a_bad_address() {
        assert_eq!(
            record().sign(&SigningKey::from_bytes(&[8; 32])),
            Err(StorageRecordError::BadSignature)
        );
        for address in ["", "a b:1", "é:1", &"a".repeat(MAX_ADDRESS_BYTES + 1)] {
            let mut bad = record();
            bad.address = address.to_string();
            assert_eq!(bad.sign(&key()), Err(StorageRecordError::BadAddress));
        }
    }
}
