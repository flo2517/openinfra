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
    #[error("the statement is version {0}; this reader takes version 2 only")]
    Version(u32),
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

/// Version 2 (ADR-049 Amendment 6, part three): the account and the rotation counter are signed too,
/// so a statement cannot be used for another account, or for a key the chain has since replaced.
pub const CONTEXT_V2: &str = "openinfra/provider-key-statement/v2";
/// The version word a version 2 statement carries, in the signed bytes.
pub const VERSION_V2: u32 = 2;
/// The account length a version 2 statement binds.
pub const ACCOUNT_LEN: usize = 32;
/// Version word (u32, big-endian) + genesis + account + counter (u64, big-endian).
const HEADER_V2_LEN: usize = 4 + GENESIS_LEN + ACCOUNT_LEN + 8;

/// What a verified version 2 statement carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementV2Parts {
    pub genesis: [u8; GENESIS_LEN],
    pub account: [u8; ACCOUNT_LEN],
    /// The chain's rotation counter for the key in force, at the head the statement was made for.
    pub rotations: u64,
    /// The composite public key: Ed25519 (32) then ML-DSA-65 (1952).
    pub public: Vec<u8>,
}

/// The signed bytes of a version 2 statement, in this order, all big-endian where a number:
/// version (u32) | genesis (32) | account (32) | rotations (u64) | composite public key.
fn body_v2(
    genesis: &[u8; GENESIS_LEN],
    account: &[u8; ACCOUNT_LEN],
    rotations: u64,
    public: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(HEADER_V2_LEN + public.len());
    body.extend_from_slice(&VERSION_V2.to_be_bytes());
    body.extend_from_slice(genesis);
    body.extend_from_slice(account);
    body.extend_from_slice(&rotations.to_be_bytes());
    body.extend_from_slice(public);
    body
}

/// The byte length of a version 2 statement under Composite65.
pub fn statement_v2_len() -> usize {
    HEADER_V2_LEN + ParamSet::Composite65.public_key_size() + ParamSet::Composite65.signature_size()
}

/// Signs the version 2 statement for `key`, bound to `genesis`, `account` and the counter the key is in force at.
pub fn sign_statement_v2(
    key: &CompositeKeyPair,
    genesis: &[u8; GENESIS_LEN],
    account: &[u8; ACCOUNT_LEN],
    rotations: u64,
) -> Result<Vec<u8>, StatementError> {
    if key.param_set() != ParamSet::Composite65 {
        return Err(StatementError::ParamSet);
    }
    let public = key.public_key();
    let mut message = body_v2(genesis, account, rotations, &public);
    let signature = key.sign(CONTEXT_V2, &message)?;
    message.extend_from_slice(&signature);
    Ok(message)
}

/// Checks a version 2 statement's length, version and composite signature, and returns what it carries.
/// The chain checks (genesis, account, key in force, counter) are the reader's job.
pub fn verify_statement_v2(statement: &[u8]) -> Result<StatementV2Parts, StatementError> {
    let want = statement_v2_len();
    if statement.len() != want {
        return Err(StatementError::Length {
            got: statement.len(),
            want,
        });
    }
    let version = u32::from_be_bytes(statement[..4].try_into().expect("four bytes"));
    if version != VERSION_V2 {
        return Err(StatementError::Version(version));
    }
    let public_end = HEADER_V2_LEN + ParamSet::Composite65.public_key_size();
    let public = &statement[HEADER_V2_LEN..public_end];
    verify(
        public,
        CONTEXT_V2,
        &statement[..public_end],
        &statement[public_end..],
    )?;
    let mut genesis = [0u8; GENESIS_LEN];
    genesis.copy_from_slice(&statement[4..4 + GENESIS_LEN]);
    let mut account = [0u8; ACCOUNT_LEN];
    account.copy_from_slice(&statement[4 + GENESIS_LEN..4 + GENESIS_LEN + ACCOUNT_LEN]);
    let counter_at = 4 + GENESIS_LEN + ACCOUNT_LEN;
    let rotations = u64::from_be_bytes(
        statement[counter_at..counter_at + 8]
            .try_into()
            .expect("eight bytes"),
    );
    Ok(StatementV2Parts {
        genesis,
        account,
        rotations,
        public: public.to_vec(),
    })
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

#[cfg(test)]
mod v2_tests {
    use super::*;

    const GENESIS: [u8; GENESIS_LEN] = [0x7c; GENESIS_LEN];
    const ACCOUNT: [u8; ACCOUNT_LEN] = [0xa3; ACCOUNT_LEN];

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).unwrap()
    }

    /// The Go side's vector: a statement made by Go, which this reader must verify.
    const GO_VECTOR_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/providerkey/testdata/statement_v2_go.json"
    );
    /// The Rust side's vector: written by `write_rust_v2_vector`, read by the Go side's tests.
    const RUST_VECTOR_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/providerkey/testdata/statement_v2_rust.json"
    );

    #[test]
    fn the_bytes_are_the_documented_layout_big_endian() {
        let statement =
            sign_statement_v2(&key(), &GENESIS, &ACCOUNT, 0x0102_0304_0506_0708).unwrap();
        assert_eq!(statement.len(), statement_v2_len());
        assert_eq!(&statement[..4], &2u32.to_be_bytes());
        assert_eq!(&statement[4..36], &GENESIS);
        assert_eq!(&statement[36..68], &ACCOUNT);
        assert_eq!(&statement[68..76], &0x0102_0304_0506_0708u64.to_be_bytes());
    }

    #[test]
    fn a_statement_verifies_and_carries_its_account_and_counter() {
        let k = key();
        let statement = sign_statement_v2(&k, &GENESIS, &ACCOUNT, 9).unwrap();
        let parts = verify_statement_v2(&statement).unwrap();
        assert_eq!(
            parts,
            StatementV2Parts {
                genesis: GENESIS,
                account: ACCOUNT,
                rotations: 9,
                public: k.public_key(),
            }
        );
    }

    #[test]
    fn an_edited_counter_fails_the_signature() {
        let mut statement = sign_statement_v2(&key(), &GENESIS, &ACCOUNT, 9).unwrap();
        statement[75] ^= 1;
        assert!(verify_statement_v2(&statement).is_err());
    }

    #[test]
    fn a_version_one_statement_is_refused_by_its_length() {
        let v1 = sign_statement(&key(), &GENESIS).unwrap();
        assert!(matches!(
            verify_statement_v2(&v1),
            Err(StatementError::Length { .. })
        ));
    }

    #[test]
    fn another_version_word_is_refused() {
        let mut statement = sign_statement_v2(&key(), &GENESIS, &ACCOUNT, 9).unwrap();
        statement[..4].copy_from_slice(&3u32.to_be_bytes());
        assert!(matches!(
            verify_statement_v2(&statement),
            Err(StatementError::Version(3))
        ));
    }

    /// The vector made by Go must verify here, with its own fields, and not only its signature.
    #[test]
    fn the_go_made_v2_vector_verifies_in_rust() {
        let text = std::fs::read_to_string(GO_VECTOR_PATH).unwrap();
        let vector: serde_json::Value = serde_json::from_str(&text).unwrap();
        let statement = hex::decode(vector["statement_hex"].as_str().unwrap()).unwrap();
        let parts = verify_statement_v2(&statement).unwrap();
        assert_eq!(
            hex::encode(parts.genesis),
            vector["genesis_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(parts.account),
            vector["account_hex"].as_str().unwrap()
        );
        assert_eq!(parts.rotations, vector["rotations"].as_u64().unwrap());
        assert_eq!(
            hex::encode(&parts.public[..32]),
            vector["ed25519_hex"].as_str().unwrap()
        );
    }

    /// Writes the Rust side's vector for the Go side to verify. Run once, with
    /// OPENINFRA_REGENERATE_RUST_STATEMENT_V2_VECTOR=1, and commit the file.
    #[test]
    fn write_rust_v2_vector() {
        if std::env::var("OPENINFRA_REGENERATE_RUST_STATEMENT_V2_VECTOR").as_deref() != Ok("1") {
            return;
        }
        let genesis: [u8; GENESIS_LEN] = std::array::from_fn(|i| i as u8 + 1);
        let account: [u8; ACCOUNT_LEN] = std::array::from_fn(|i| 0xA0u8.wrapping_add(i as u8));
        let rotations = 5u64;
        let k = key();
        let statement = sign_statement_v2(&k, &genesis, &account, rotations).unwrap();
        let public = k.public_key();
        let vector = serde_json::json!({
            "genesis_hex": hex::encode(genesis),
            "account_hex": hex::encode(account),
            "rotations": rotations,
            "ed25519_hex": hex::encode(&public[..32]),
            "statement_hex": hex::encode(&statement),
        });
        let text = serde_json::to_string_pretty(&vector).unwrap() + "\n";
        std::fs::write(RUST_VECTOR_PATH, text).unwrap();
    }
}
