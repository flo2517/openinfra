//! ADR-052 amendment 2, stage 2: the provider's signed statement that it enforces image signers.
//!
//! The Agent publishes it to the validators' mailboxes while the setting is on, and only then. A
//! customer's tool reads it before payment and checks it against the key registered on chain. It is
//! short-lived (at most one hour), so a replay is bounded; the Agent's own check at deployment is the
//! real guard. It is not tied to a lease, because none exists before payment.
//!
//! Fixed layout: genesis (32) | account (32) | policy version (4, little endian) | issued (8) |
//! expires (8) | enforces (1, 0 or 1) | composite signature. The signed message is the first six
//! fields. The domain label is its own context, so no other signature can pass for this one.

use crate::composite::{verify, CompositeError, CompositeKeyPair, ParamSet};

/// The composite signature context of a signer statement.
pub const CONTEXT: &str = "openinfra/image-signer-statement/v1";
/// The longest life a statement may have, in seconds.
pub const MAX_LIFETIME_SECS: u64 = 3600;
/// The policy version this build supports (ADR-052 amendment 2, the signer policy).
pub const POLICY_VERSION: u32 = 1;

const GENESIS_LEN: usize = 32;
const ACCOUNT_LEN: usize = 32;
const BODY_LEN: usize = GENESIS_LEN + ACCOUNT_LEN + 4 + 8 + 8 + 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StatementError {
    #[error("the statement key is not a Composite65 key")]
    ParamSet,
    #[error("the statement is {got} bytes, want at least {want}")]
    Length { got: usize, want: usize },
    #[error("the statement's lifetime is {0} seconds, more than an hour or not forward")]
    Lifetime(u64),
    #[error("the statement is not valid at this time")]
    Expired,
    #[error("the statement's signature does not verify under the registered key")]
    BadSignature,
    #[error("the statement is for another policy version")]
    Version,
    #[error("the statement is for another chain or account")]
    Binding,
    #[error("composite: {0}")]
    Composite(#[from] CompositeError),
}

/// The fields of a statement, once its signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub genesis: [u8; GENESIS_LEN],
    pub account: [u8; ACCOUNT_LEN],
    pub policy_version: u32,
    pub issued: u64,
    pub expires: u64,
    pub enforces: bool,
}

/// Signs a statement for `key`. Refuses a lifetime that is not forward or is over an hour.
pub fn sign_statement(
    key: &CompositeKeyPair,
    statement: &Statement,
) -> Result<Vec<u8>, StatementError> {
    if key.param_set() != ParamSet::Composite65 {
        return Err(StatementError::ParamSet);
    }
    let life = statement.expires.saturating_sub(statement.issued);
    if statement.expires <= statement.issued || life > MAX_LIFETIME_SECS {
        return Err(StatementError::Lifetime(life));
    }
    let mut message = body(statement);
    let signature = key.sign(CONTEXT, &message)?;
    message.extend_from_slice(&signature);
    Ok(message)
}

/// Checks a statement under the key registered on chain, for this chain, this account, this policy
/// version and this time. Any failure means "does not enforce" to a caller.
pub fn verify_statement(
    registered_key: &[u8],
    genesis: &[u8; GENESIS_LEN],
    account: &[u8; ACCOUNT_LEN],
    now: u64,
    bytes: &[u8],
) -> Result<Statement, StatementError> {
    let signature_len = ParamSet::Composite65.signature_size();
    if bytes.len() < BODY_LEN + signature_len {
        return Err(StatementError::Length {
            got: bytes.len(),
            want: BODY_LEN + signature_len,
        });
    }
    let (signed, signature) = bytes.split_at(BODY_LEN);
    verify(registered_key, CONTEXT, signed, signature).map_err(|_| StatementError::BadSignature)?;
    let parsed = parse(signed);
    if parsed.genesis != *genesis || parsed.account != *account {
        return Err(StatementError::Binding);
    }
    if parsed.policy_version != POLICY_VERSION {
        return Err(StatementError::Version);
    }
    let life = parsed.expires.saturating_sub(parsed.issued);
    if parsed.expires <= parsed.issued || life > MAX_LIFETIME_SECS {
        return Err(StatementError::Lifetime(life));
    }
    if now < parsed.issued || now >= parsed.expires {
        return Err(StatementError::Expired);
    }
    Ok(parsed)
}

fn body(statement: &Statement) -> Vec<u8> {
    let mut out = Vec::with_capacity(BODY_LEN);
    out.extend_from_slice(&statement.genesis);
    out.extend_from_slice(&statement.account);
    out.extend_from_slice(&statement.policy_version.to_le_bytes());
    out.extend_from_slice(&statement.issued.to_le_bytes());
    out.extend_from_slice(&statement.expires.to_le_bytes());
    out.push(u8::from(statement.enforces));
    out
}

fn parse(bytes: &[u8]) -> Statement {
    let mut genesis = [0u8; GENESIS_LEN];
    genesis.copy_from_slice(&bytes[..GENESIS_LEN]);
    let mut account = [0u8; ACCOUNT_LEN];
    account.copy_from_slice(&bytes[GENESIS_LEN..GENESIS_LEN + ACCOUNT_LEN]);
    let mut at = GENESIS_LEN + ACCOUNT_LEN;
    let policy_version = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
    at += 4;
    let issued = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    at += 8;
    let expires = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    at += 8;
    Statement {
        genesis,
        account,
        policy_version,
        issued,
        expires,
        enforces: bytes[at] == 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [7; 32];
    const ACCOUNT: [u8; 32] = [9; 32];

    fn statement(issued: u64, expires: u64) -> Statement {
        Statement {
            genesis: GENESIS,
            account: ACCOUNT,
            policy_version: POLICY_VERSION,
            issued,
            expires,
            enforces: true,
        }
    }

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).expect("key")
    }

    #[test]
    fn a_fresh_statement_verifies_for_its_chain_account_and_time() {
        let k = key();
        let bytes = sign_statement(&k, &statement(1000, 2000)).expect("sign");
        let parsed =
            verify_statement(&k.public_key(), &GENESIS, &ACCOUNT, 1500, &bytes).expect("verifies");
        assert!(parsed.enforces);
    }

    #[test]
    fn expiry_wrong_chain_wrong_account_and_wrong_key_are_refused() {
        let k = key();
        let bytes = sign_statement(&k, &statement(1000, 2000)).expect("sign");
        assert_eq!(
            verify_statement(&k.public_key(), &GENESIS, &ACCOUNT, 2000, &bytes),
            Err(StatementError::Expired)
        );
        assert_eq!(
            verify_statement(&k.public_key(), &[8; 32], &ACCOUNT, 1500, &bytes),
            Err(StatementError::Binding)
        );
        assert_eq!(
            verify_statement(&k.public_key(), &GENESIS, &[8; 32], 1500, &bytes),
            Err(StatementError::Binding)
        );
        let other = key();
        assert_eq!(
            verify_statement(&other.public_key(), &GENESIS, &ACCOUNT, 1500, &bytes),
            Err(StatementError::BadSignature)
        );
    }

    #[test]
    fn a_tampered_flag_fails_the_signature() {
        let k = key();
        let mut bytes = sign_statement(&k, &statement(1000, 2000)).expect("sign");
        bytes[BODY_LEN - 1] = 0;
        assert_eq!(
            verify_statement(&k.public_key(), &GENESIS, &ACCOUNT, 1500, &bytes),
            Err(StatementError::BadSignature)
        );
    }

    #[test]
    fn a_lifetime_over_an_hour_is_refused_when_signing_and_reading() {
        let k = key();
        assert_eq!(
            sign_statement(&k, &statement(1000, 1000 + MAX_LIFETIME_SECS + 1)),
            Err(StatementError::Lifetime(MAX_LIFETIME_SECS + 1))
        );
        assert_eq!(
            sign_statement(&k, &statement(2000, 1000)),
            Err(StatementError::Lifetime(0))
        );
    }
}
