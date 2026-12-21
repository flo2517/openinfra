//! ADR-051 §4 SecretUpdate: the Agent's mirror of the Control Plane's
//! `internal/secretupdate` package. It holds the signed digest, the HPKE info
//! and the composite context, so that the Agent verifies exactly the bytes the
//! tenant signed. The two sides must agree byte for byte; the fixed vectors in
//! the tests below are the same ones the Go tests assert.
//!
//! This module is the Stage 2 contract primitive only. It does not read the
//! mailbox, open envelopes or write any secret mount.

use crate::composite::{self, CompositeError};
use sha2::{Digest, Sha256};

/// NUL-terminated domain prefix of the signed digest.
pub const DIGEST_PREFIX: &[u8] = b"openinfra-secret-update-sig-v1\0";
/// NUL-terminated domain prefix of the HPKE info.
pub const INFO_PREFIX: &[u8] = b"openinfra-secret-update-v1\0";
/// The composite signature's surface context.
pub const COMPOSITE_CONTEXT: &str = "openinfra/secret-update/v1";

/// sha256 of the secret name: the secret's identifier on the wire.
pub fn secret_id(name: &str) -> [u8; 32] {
    Sha256::digest(name.as_bytes()).into()
}

/// The 32-byte digest the composite TSI signature covers.
pub fn signing_digest(
    genesis: &[u8; 32],
    lease_id: u64,
    secret_id: &[u8; 32],
    version: u64,
    not_after_block: u64,
    envelope: &[u8],
) -> [u8; 32] {
    let envelope_hash: [u8; 32] = Sha256::digest(envelope).into();
    let mut h = Sha256::new();
    h.update(DIGEST_PREFIX);
    h.update(genesis);
    h.update(lease_id.to_le_bytes());
    h.update(secret_id);
    h.update(version.to_le_bytes());
    h.update(not_after_block.to_le_bytes());
    h.update(envelope_hash);
    h.finalize().into()
}

/// The HPKE info for one SecretUpdate sealed to the provider's key.
pub fn info(genesis: &[u8; 32], lease_id: u64, secret_id: &[u8; 32], version: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(INFO_PREFIX.len() + 32 + 8 + 32 + 8);
    out.extend_from_slice(INFO_PREFIX);
    out.extend_from_slice(genesis);
    out.extend_from_slice(&lease_id.to_le_bytes());
    out.extend_from_slice(secret_id);
    out.extend_from_slice(&version.to_le_bytes());
    out
}

/// Verify the composite TSI signature over the digest of the given fields.
/// `tsi_public_key` must come from the spec the lease was committed with.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    tsi_public_key: &[u8],
    genesis: &[u8; 32],
    lease_id: u64,
    secret_id: &[u8; 32],
    version: u64,
    not_after_block: u64,
    envelope: &[u8],
    signature: &[u8],
) -> Result<(), CompositeError> {
    let digest = signing_digest(
        genesis,
        lease_id,
        secret_id,
        version,
        not_after_block,
        envelope,
    );
    composite::verify(tsi_public_key, COMPOSITE_CONTEXT, &digest, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Same fixed inputs as control-plane/internal/secretupdate/secretupdate_test.go.
    const GENESIS: [u8; 32] = [0x11; 32];
    const LEASE: u64 = 7;
    const VERSION: u64 = 3;
    const NOT_AFTER: u64 = 1000;
    const ENVELOPE: &[u8] = b"sealed-envelope-bytes";

    const VECTOR_SECRET_ID: &str =
        "47facce23a4e378e2db6678d49886c2c01fb69ec0fba65258571f9c19c06eb7f";
    const VECTOR_DIGEST: &str = "0dc41e9a802c44e72e784460ac8c5ed986a023af4987724b2b02b50111e0ccf5";
    const VECTOR_INFO: &str = "6f70656e696e6672612d7365637265742d7570646174652d7631001111111111111111111111111111111111111111111111111111111111111111070000000000000047facce23a4e378e2db6678d49886c2c01fb69ec0fba65258571f9c19c06eb7f0300000000000000";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    fn key() -> composite::CompositeKeyPair {
        composite::CompositeKeyPair::from_seed(
            composite::ParamSet::Composite65,
            &[0x42u8; composite::SEED_SIZE],
        )
        .unwrap()
    }

    #[test]
    fn vectors_match_go_mirror() {
        let sid = secret_id("db-password");
        assert_eq!(hex(&sid), VECTOR_SECRET_ID);
        let d = signing_digest(&GENESIS, LEASE, &sid, VERSION, NOT_AFTER, ENVELOPE);
        assert_eq!(hex(&d), VECTOR_DIGEST);
        assert_eq!(hex(&info(&GENESIS, LEASE, &sid, VERSION)), VECTOR_INFO);
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let k = key();
        let sid = secret_id("db-password");
        let d = signing_digest(&GENESIS, LEASE, &sid, VERSION, NOT_AFTER, ENVELOPE);
        let sig = k.sign(COMPOSITE_CONTEXT, &d).unwrap();
        verify(
            &k.public_key(),
            &GENESIS,
            LEASE,
            &sid,
            VERSION,
            NOT_AFTER,
            ENVELOPE,
            &sig,
        )
        .unwrap();
    }

    #[test]
    fn every_bound_field_is_enforced() {
        let k = key();
        let pubk = k.public_key();
        let sid = secret_id("db-password");
        let d = signing_digest(&GENESIS, LEASE, &sid, VERSION, NOT_AFTER, ENVELOPE);
        let sig = k.sign(COMPOSITE_CONTEXT, &d).unwrap();
        let mut other_genesis = GENESIS;
        other_genesis[0] ^= 1;
        let other_sid = secret_id("other");
        assert!(verify(
            &pubk,
            &other_genesis,
            LEASE,
            &sid,
            VERSION,
            NOT_AFTER,
            ENVELOPE,
            &sig
        )
        .is_err());
        assert!(verify(
            &pubk,
            &GENESIS,
            LEASE + 1,
            &sid,
            VERSION,
            NOT_AFTER,
            ENVELOPE,
            &sig
        )
        .is_err());
        assert!(
            verify(&pubk, &GENESIS, LEASE, &other_sid, VERSION, NOT_AFTER, ENVELOPE, &sig).is_err()
        );
        assert!(verify(
            &pubk,
            &GENESIS,
            LEASE,
            &sid,
            VERSION + 1,
            NOT_AFTER,
            ENVELOPE,
            &sig
        )
        .is_err());
        assert!(verify(
            &pubk,
            &GENESIS,
            LEASE,
            &sid,
            VERSION,
            NOT_AFTER + 1,
            ENVELOPE,
            &sig
        )
        .is_err());
        assert!(verify(
            &pubk,
            &GENESIS,
            LEASE,
            &sid,
            VERSION,
            NOT_AFTER,
            b"tampered",
            &sig
        )
        .is_err());
    }

    #[test]
    fn refuses_stripped_missing_and_foreign_context() {
        let k = key();
        let sid = secret_id("db-password");
        let d = signing_digest(&GENESIS, LEASE, &sid, VERSION, NOT_AFTER, ENVELOPE);
        let sig = k.sign(COMPOSITE_CONTEXT, &d).unwrap();
        // Ed25519 half alone, and nothing at all, must not verify.
        assert!(verify(
            &k.public_key(),
            &GENESIS,
            LEASE,
            &sid,
            VERSION,
            NOT_AFTER,
            ENVELOPE,
            &sig[..64]
        )
        .is_err());
        assert!(verify(
            &k.public_key(),
            &GENESIS,
            LEASE,
            &sid,
            VERSION,
            NOT_AFTER,
            ENVELOPE,
            &[]
        )
        .is_err());
        // The same digest signed under another surface's context must not verify here.
        let foreign = k.sign("openinfra/eventlog/v1", &d).unwrap();
        assert!(verify(
            &k.public_key(),
            &GENESIS,
            LEASE,
            &sid,
            VERSION,
            NOT_AFTER,
            ENVELOPE,
            &foreign
        )
        .is_err());
    }

    #[test]
    fn lease_id_is_little_endian_in_info() {
        let info = info(&GENESIS, 1, &secret_id("x"), 0);
        let off = INFO_PREFIX.len() + 32;
        assert_eq!(&info[off..off + 8], &[1, 0, 0, 0, 0, 0, 0, 0]);
    }
}
