//! ADR-053 Amendment 4, choice 4: the provider's key statement, written on the
//! provider's side. It binds the composite key (Ed25519 plus ML-DSA-65) to the
//! chain's genesis and is signed by that key under its own context. The reader
//! (`control-plane/internal/providerkey`) checks the Ed25519 half against the chain,
//! then the signature over both halves, and uses the composite key from it.
//!
//! Fixed layout, one format: genesis (32) | Ed25519 public key (32) | ML-DSA-65
//! public key (1952) | composite signature (3373). The signed message is the first
//! three fields, so the signature covers the genesis and both keys.

use crate::composite::{verify, CompositeError, CompositeKeyPair, ParamSet};

/// The composite signature context of a key statement.
pub const CONTEXT: &str = "openinfra/provider-key-statement/v1";
/// The genesis hash length the statement binds.
pub const GENESIS_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum StatementError {
    #[error("the key statement uses the Composite65 parameter set")]
    ParamSet,
    #[error("statement is {got} bytes, want {want}")]
    Length { got: usize, want: usize },
    #[error("composite: {0}")]
    Composite(#[from] CompositeError),
}

/// The byte length of a key statement under Composite65.
pub fn statement_len() -> usize {
    let public = ParamSet::Composite65.public_key_size();
    let signature = ParamSet::Composite65.signature_size();
    GENESIS_LEN + public + signature
}

/// Signs the statement for `key`, bound to `genesis`. Refuses any other parameter set.
pub fn sign_statement(
    key: &CompositeKeyPair,
    genesis: &[u8; GENESIS_LEN],
) -> Result<Vec<u8>, StatementError> {
    if key.param_set() != ParamSet::Composite65 {
        return Err(StatementError::ParamSet);
    }
    let public = key.public_key();
    let mut message = Vec::with_capacity(GENESIS_LEN + public.len());
    message.extend_from_slice(genesis);
    message.extend_from_slice(&public);
    let signature = key.sign(CONTEXT, &message)?;
    message.extend_from_slice(&signature);
    Ok(message)
}

/// Checks a statement's length and its composite signature, and returns the
/// composite public key it carries. The chain checks (genesis, Ed25519 key) are the
/// reader's job, not this function's.
pub fn verify_statement(statement: &[u8]) -> Result<Vec<u8>, StatementError> {
    let want = statement_len();
    if statement.len() != want {
        return Err(StatementError::Length {
            got: statement.len(),
            want,
        });
    }
    let public_end = GENESIS_LEN + ParamSet::Composite65.public_key_size();
    let public = &statement[GENESIS_LEN..public_end];
    verify(
        public,
        CONTEXT,
        &statement[..public_end],
        &statement[public_end..],
    )?;
    Ok(public.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; GENESIS_LEN] = [0x5a; GENESIS_LEN];

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).unwrap()
    }

    #[test]
    fn the_statement_has_the_fixed_length_and_leads_with_the_genesis() {
        let statement = sign_statement(&key(), &GENESIS).unwrap();
        assert_eq!(statement.len(), statement_len());
        assert_eq!(&statement[..GENESIS_LEN], &GENESIS);
    }

    #[test]
    fn a_statement_verifies_and_carries_the_composite_key() {
        let k = key();
        let statement = sign_statement(&k, &GENESIS).unwrap();
        assert_eq!(verify_statement(&statement).unwrap(), k.public_key());
    }

    #[test]
    fn a_changed_genesis_fails_the_signature() {
        let mut statement = sign_statement(&key(), &GENESIS).unwrap();
        statement[0] ^= 1;
        assert!(verify_statement(&statement).is_err());
    }

    #[test]
    fn a_wrong_length_is_refused_before_verifying() {
        let statement = sign_statement(&key(), &GENESIS).unwrap();
        assert!(matches!(
            verify_statement(&statement[..statement.len() - 1]),
            Err(StatementError::Length { .. })
        ));
    }

    #[test]
    fn composite87_is_refused() {
        let k = CompositeKeyPair::generate(ParamSet::Composite87).unwrap();
        assert!(matches!(
            sign_statement(&k, &GENESIS),
            Err(StatementError::ParamSet)
        ));
    }

    /// The committed vector, written by the Go side's tests and by
    /// `write_go_vector`, must verify here too: the cross-language check.
    #[test]
    fn the_committed_go_vector_verifies_in_rust() {
        let text = std::fs::read_to_string(GO_VECTOR_PATH).unwrap();
        let vector: serde_json::Value = serde_json::from_str(&text).unwrap();
        let statement = hex::decode(vector["statement_hex"].as_str().unwrap()).unwrap();
        let public = verify_statement(&statement).unwrap();
        assert_eq!(
            hex::encode(&public[..32]),
            vector["ed25519_hex"].as_str().unwrap()
        );
    }

    const GO_VECTOR_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/providerkey/testdata/statement_v1.json"
    );

    /// Regenerates the vector: `cargo test -p agent-core write_go_vector -- --ignored`.
    /// The seed is a test key, not a real identity.
    #[test]
    #[ignore = "regenerates control-plane/internal/providerkey/testdata"]
    fn write_go_vector() {
        let seed = [0x42u8; 64];
        let k = CompositeKeyPair::from_seed(ParamSet::Composite65, &seed).unwrap();
        let statement = sign_statement(&k, &GENESIS).unwrap();
        let vector = serde_json::json!({
            "format": "openinfra-provider-key-statement-v1",
            "genesis_hex": hex::encode(GENESIS),
            "ed25519_hex": hex::encode(&k.public_key()[..32]),
            "statement_hex": hex::encode(&statement),
        });
        std::fs::write(
            GO_VECTOR_PATH,
            serde_json::to_string_pretty(&vector).unwrap() + "\n",
        )
        .unwrap();
    }
}
