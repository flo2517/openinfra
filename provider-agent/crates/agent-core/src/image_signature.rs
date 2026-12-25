//! ADR-052 Stage 1: verification of tenant image signatures.
//!
//! This module is the verifier only. It is not yet called from the deploy
//! path: the signature set has no carrier in `DeployRequest` yet (ADR-052 §4
//! puts it in the ADR-045 spec envelope), so report-only wiring waits for
//! that carrier. Signer policy: the tenant is the only signer (ADR-052
//! Decision Q3), and publishers use the composite Ed25519 + ML-DSA-65 key
//! (Decision Q7, ADR-050 §1). ML-DSA-87 keys are refused here.
//!
//! Signed message (ADR-052 §4), passed to `composite::verify` with the
//! context `IMAGE_SIGNATURE_CONTEXT`. The composite layer adds its own domain
//! prefix (ADR-050 §1) and length-prefixes the context, so the payload is:
//!
//! `image_digest (32 raw bytes) || signer_id (32 bytes) || scheme_id (1 byte)`
//!
//! `signer_id` is the composite short id of the publisher key, and
//! `scheme_id` is the composite parameter-set byte (`ParamSet::Composite65`).

use crate::composite::{self, CompositeKeyPair, ParamSet};

/// Composite context for image signatures (ADR-052 §4).
pub const IMAGE_SIGNATURE_CONTEXT: &str = "openinfra-image-signature-v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ImageSignatureError {
    #[error("image digest must be sha256:<64 lowercase hex>")]
    InvalidDigest,
    #[error("publisher key must be a composite Ed25519 + ML-DSA-65 public key")]
    UnsupportedKey,
    #[error("image signature does not verify")]
    InvalidSignature,
}

/// Parses `sha256:<64 lowercase hex>` into its 32 raw bytes.
pub fn image_digest_bytes(digest: &str) -> Result<[u8; 32], ImageSignatureError> {
    let hex_part = digest
        .strip_prefix("sha256:")
        .ok_or(ImageSignatureError::InvalidDigest)?;
    let well_formed = hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !well_formed {
        return Err(ImageSignatureError::InvalidDigest);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out).map_err(|_| ImageSignatureError::InvalidDigest)?;
    Ok(out)
}

/// Builds the ADR-052 §4 payload for a digest, signer and scheme.
pub fn signed_message(digest: &[u8; 32], signer_id: &[u8; 32], scheme_id: u8) -> Vec<u8> {
    let mut message = Vec::with_capacity(65);
    message.extend_from_slice(digest);
    message.extend_from_slice(signer_id);
    message.push(scheme_id);
    message
}

/// Signs an image digest with a publisher key. Used by tooling and tests.
pub fn sign_image_digest(
    keypair: &CompositeKeyPair,
    digest: &str,
) -> Result<Vec<u8>, ImageSignatureError> {
    if keypair.param_set() != ParamSet::Composite65 {
        return Err(ImageSignatureError::UnsupportedKey);
    }
    let digest = image_digest_bytes(digest)?;
    let message = signed_message(&digest, &keypair.short_id(), keypair.param_set() as u8);
    keypair
        .sign(IMAGE_SIGNATURE_CONTEXT, &message)
        .map_err(|_| ImageSignatureError::InvalidSignature)
}

/// Verifies that `signature` is the publisher's signature over `digest`.
/// Refuses any key that is not a composite Ed25519 + ML-DSA-65 key.
pub fn verify_image_signature(
    publisher_public_key: &[u8],
    digest: &str,
    signature: &[u8],
) -> Result<(), ImageSignatureError> {
    let param_set = ParamSet::of_public_key(publisher_public_key)
        .map_err(|_| ImageSignatureError::UnsupportedKey)?;
    if param_set != ParamSet::Composite65 {
        return Err(ImageSignatureError::UnsupportedKey);
    }
    let digest = image_digest_bytes(digest)?;
    let signer_id = composite::short_id(publisher_public_key);
    let message = signed_message(&digest, &signer_id, param_set as u8);
    composite::verify(
        publisher_public_key,
        IMAGE_SIGNATURE_CONTEXT,
        &message,
        signature,
    )
    .map_err(|_| ImageSignatureError::InvalidSignature)
}

/// ADR-052 amendment 2, stage 1 (report-only): the result for one carried signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureReport {
    Valid,
    DoesNotVerify,
    UnsupportedKey,
}

impl SignatureReport {
    pub fn label(self) -> &'static str {
        match self {
            Self::Valid => "valid for the key it carries",
            Self::DoesNotVerify => {
                "does not verify (wrong key, or the digest changed after signing)"
            }
            Self::UnsupportedKey => {
                "unsupported key (only composite Ed25519 + ML-DSA-65 is accepted)"
            }
        }
    }
}

/// Checks each carried (publisher key, signature) pair against `digest`. It only reports: it never
/// refuses or delays a deployment, and the caller decides what to log.
pub fn report_signatures(digest: &str, carried: &[(&[u8], &[u8])]) -> Vec<SignatureReport> {
    carried
        .iter()
        .map(
            |(key, signature)| match verify_image_signature(key, digest, signature) {
                Ok(()) => SignatureReport::Valid,
                Err(ImageSignatureError::UnsupportedKey) => SignatureReport::UnsupportedKey,
                Err(_) => SignatureReport::DoesNotVerify,
            },
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER_DIGEST: &str =
        "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn publisher() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).expect("generate publisher key")
    }

    #[test]
    fn valid_signature_over_the_digest_verifies() {
        let key = publisher();
        let signature = sign_image_digest(&key, DIGEST).expect("sign");
        assert_eq!(
            verify_image_signature(&key.public_key(), DIGEST, &signature),
            Ok(())
        );
    }

    #[test]
    fn signature_over_a_different_digest_is_refused() {
        let key = publisher();
        let signature = sign_image_digest(&key, DIGEST).expect("sign");
        assert_eq!(
            verify_image_signature(&key.public_key(), OTHER_DIGEST, &signature),
            Err(ImageSignatureError::InvalidSignature)
        );
    }

    #[test]
    fn signature_from_another_publisher_is_refused() {
        let signer = publisher();
        let other = publisher();
        let signature = sign_image_digest(&signer, DIGEST).expect("sign");
        assert_eq!(
            verify_image_signature(&other.public_key(), DIGEST, &signature),
            Err(ImageSignatureError::InvalidSignature)
        );
    }

    #[test]
    fn truncated_signature_is_refused() {
        let key = publisher();
        let mut signature = sign_image_digest(&key, DIGEST).expect("sign");
        signature.truncate(signature.len() - 1);
        assert_eq!(
            verify_image_signature(&key.public_key(), DIGEST, &signature),
            Err(ImageSignatureError::InvalidSignature)
        );
    }

    #[test]
    fn stripped_ml_dsa_component_is_refused() {
        let key = publisher();
        let mut signature = sign_image_digest(&key, DIGEST).expect("sign");
        // Keep the Ed25519 half valid and zero the ML-DSA half: both must verify.
        let ed_len = 64;
        for byte in &mut signature[ed_len..] {
            *byte = 0;
        }
        assert_eq!(
            verify_image_signature(&key.public_key(), DIGEST, &signature),
            Err(ImageSignatureError::InvalidSignature)
        );
    }

    #[test]
    fn composite87_publisher_key_is_refused() {
        let key = CompositeKeyPair::generate(ParamSet::Composite87).expect("generate");
        assert_eq!(
            verify_image_signature(&key.public_key(), DIGEST, &[0u8; 1]),
            Err(ImageSignatureError::UnsupportedKey)
        );
    }

    #[test]
    fn malformed_digests_are_refused() {
        assert_eq!(
            image_digest_bytes("busybox:1.36"),
            Err(ImageSignatureError::InvalidDigest)
        );
        assert_eq!(
            image_digest_bytes(&format!("sha256:{}", "A".repeat(64))),
            Err(ImageSignatureError::InvalidDigest)
        );
        assert_eq!(
            image_digest_bytes(&format!("sha256:{}", "a".repeat(63))),
            Err(ImageSignatureError::InvalidDigest)
        );
    }

    #[test]
    fn report_says_valid_wrong_key_and_changed_digest_without_refusing() {
        let key = publisher();
        let other = publisher();
        let signature = sign_image_digest(&key, DIGEST).expect("sign");
        let other_signature = sign_image_digest(&other, DIGEST).expect("sign");
        let public = key.public_key();
        let other_public = other.public_key();
        let carried: Vec<(&[u8], &[u8])> = vec![
            (&public, &signature),
            (&other_public, &signature),
            // Another key's own signature is valid too: the report says nothing about who may sign.
            (&other_public, &other_signature),
        ];
        assert_eq!(
            report_signatures(DIGEST, &carried),
            vec![
                SignatureReport::Valid,
                SignatureReport::DoesNotVerify,
                SignatureReport::Valid,
            ]
        );
        assert_eq!(
            report_signatures(OTHER_DIGEST, &carried[..1]),
            vec![SignatureReport::DoesNotVerify]
        );
        assert!(report_signatures(DIGEST, &[]).is_empty());
    }
}

#[cfg(test)]
mod cross_language_tests {
    use super::*;

    // Produced by the Go tenant signer (control-plane tenantclient
    // SignImageDigest) from a fixed seed of 0x07 bytes over
    // `sha256:1111...1111`. The Rust verifier must accept it: this is the
    // check that the two sides build the same payload and context.
    const VECTOR: &str = include_str!("../testdata/image-signature-go-vector.txt");
    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    fn field(name: &str) -> Vec<u8> {
        let line = VECTOR
            .lines()
            .find_map(|line| line.strip_prefix(name).map(str::trim))
            .expect("vector field present");
        hex::decode(line).expect("vector field is hex")
    }

    #[test]
    fn rust_verifier_accepts_a_go_produced_signature() {
        let public_key = field("VEC_PK ");
        let signature = field("VEC_SIG ");
        assert_eq!(
            verify_image_signature(&public_key, DIGEST, &signature),
            Ok(())
        );
    }

    #[test]
    fn rust_verifier_refuses_the_go_signature_over_another_digest() {
        let public_key = field("VEC_PK ");
        let signature = field("VEC_SIG ");
        let other = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        assert_eq!(
            verify_image_signature(&public_key, other, &signature),
            Err(ImageSignatureError::InvalidSignature)
        );
    }
}
