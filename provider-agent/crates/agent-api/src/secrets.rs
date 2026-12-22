//! Tenant secrets at the Agent boundary (ADR-051, Stage 1).
//!
//! `DeployRequest.secrets` is the sealed spec's secret section. This module
//! holds the rules both entry points apply to it:
//!
//! * The push-path `Deploy` RPC (the Control Plane's) refuses any secret
//!   outright ([`refuse_custodial_secrets`]): ADR-051 P2 says the Control
//!   Plane never carries secret material, so a request that does is refused
//!   and nothing is stored or relayed.
//! * The spec-delivery path (the tenant's sealed envelope) checks the set
//!   against ADR-051's limits ([`validate_secrets`]) -- the Rust mirror of the
//!   tenant client's `tenantsecrets.ValidateSet`.
//!
//! No function here formats a secret VALUE into an error or a log line: errors
//! name the secret's NAME at most (ADR-051 threat table, "logs leak a value").

use crate::proto::SecretFile;

/// ADR-051 Q2: the most secrets one lease may carry.
pub const MAX_SECRETS_PER_LEASE: usize = 16;
/// ADR-051 Q2: the largest single secret value (64 KiB).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
/// A secret name is at most this many bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// ADR-045 §4's sealed-envelope bound (256 KiB), which also bounds the
/// secret material in one spec (mirrors `tenantsecrets.MaxEnvelopeBytes`).
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`: a single plain path component, so a
/// name is always safe to join onto the secret mount (mirrors
/// `tenantsecrets.ValidateName`).
pub fn validate_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid secret name {name:?} (1-{MAX_NAME_BYTES} chars of [A-Za-z0-9._-], \
             starting with a letter or digit)"
        ))
    }
}

/// Checks a secret set against ADR-051's limits: at most 16 secrets, valid
/// unique names, no empty value, each value at most 64 KiB, and the values
/// plus names within the 256 KiB envelope bound. Returns a message that never
/// contains a value.
pub fn validate_secrets(secrets: &[SecretFile]) -> Result<(), String> {
    if secrets.len() > MAX_SECRETS_PER_LEASE {
        return Err(format!(
            "{} secrets (maximum {MAX_SECRETS_PER_LEASE})",
            secrets.len()
        ));
    }
    let mut seen = std::collections::HashSet::with_capacity(secrets.len());
    let mut total = 0usize;
    for secret in secrets {
        validate_name(&secret.name)?;
        if !seen.insert(secret.name.as_str()) {
            return Err(format!("duplicate secret name {:?}", secret.name));
        }
        if secret.value.is_empty() {
            return Err(format!("secret {:?} has an empty value", secret.name));
        }
        if secret.value.len() > MAX_SECRET_BYTES {
            return Err(format!(
                "secret {:?} is {} bytes (maximum {MAX_SECRET_BYTES})",
                secret.name,
                secret.value.len()
            ));
        }
        total += secret.value.len() + secret.name.len();
    }
    if total > MAX_ENVELOPE_BYTES {
        return Err(format!(
            "{total} bytes of secret material (the envelope bound is {MAX_ENVELOPE_BYTES})"
        ));
    }
    Ok(())
}

/// The push-path refusal (ADR-051 §3, "custodial requests refuse secrets").
pub fn refuse_custodial_secrets(secrets: &[SecretFile]) -> Result<(), String> {
    if secrets.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "this DeployRequest carries {} secret(s) over the Control Plane's push path: \
             secrets are accepted only inside the tenant's sealed spec (ADR-051 P2) and \
             were not stored",
            secrets.len()
        ))
    }
}

/// The push-path refusal for the TSI key (ADR-051 §3). The key arrives only
/// inside the tenant's sealed spec; a Control Plane or Portal that sets it on a
/// push-path DeployRequest would choose who may rotate the tenant's secrets.
pub fn refuse_custodial_tsi(tsi_public_key: &[u8]) -> Result<(), String> {
    if tsi_public_key.is_empty() {
        Ok(())
    } else {
        Err(
            "this DeployRequest names a TSI public key over the Control Plane's push path: \
             the key is honoured only from the tenant's sealed spec (ADR-051 §3) and was not stored"
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(name: &str, len: usize) -> SecretFile {
        SecretFile {
            name: name.to_string(),
            value: vec![b'x'; len],
        }
    }

    #[test]
    fn names_follow_the_single_path_component_rule() {
        for ok in ["a", "db-password", "API_KEY.v2", "0abc", &"a".repeat(64)] {
            assert!(validate_name(ok).is_ok(), "{ok:?} refused");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-x",
            "_x",
            "a/b",
            "a\\b",
            "a b",
            "a\0b",
            "é",
            "../etc/passwd",
            &"a".repeat(65),
        ] {
            assert!(validate_name(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn set_limits_match_adr_051() {
        let many: Vec<_> = (0..=MAX_SECRETS_PER_LEASE)
            .map(|i| secret(&format!("s{i}"), 1))
            .collect();
        assert!(validate_secrets(&many[..MAX_SECRETS_PER_LEASE]).is_ok());
        assert!(validate_secrets(&many).is_err());
        assert!(validate_secrets(&[secret("a", 1), secret("a", 1)]).is_err());
        assert!(validate_secrets(&[secret("a", 0)]).is_err());
        assert!(validate_secrets(&[secret("a", MAX_SECRET_BYTES)]).is_ok());
        assert!(validate_secrets(&[secret("a", MAX_SECRET_BYTES + 1)]).is_err());
        let full = ["a", "b", "c", "d"].map(|n| secret(n, MAX_SECRET_BYTES));
        assert!(validate_secrets(&full[..3]).is_ok());
        assert!(validate_secrets(&full).is_err());
        assert!(validate_secrets(&[]).is_ok());
    }

    #[test]
    fn refusals_never_contain_a_value() {
        let canary = "CANARY-VALUE-123";
        let bad = SecretFile {
            name: "../x".into(),
            value: canary.as_bytes().to_vec(),
        };
        let dup = [
            SecretFile {
                name: "a".into(),
                value: canary.as_bytes().to_vec(),
            },
            SecretFile {
                name: "a".into(),
                value: canary.as_bytes().to_vec(),
            },
        ];
        for message in [
            validate_secrets(std::slice::from_ref(&bad)).unwrap_err(),
            validate_secrets(&dup).unwrap_err(),
            refuse_custodial_secrets(&[bad]).unwrap_err(),
        ] {
            assert!(!message.contains(canary), "value leaked: {message}");
        }
    }

    #[test]
    fn the_push_path_refuses_any_secret() {
        assert!(refuse_custodial_secrets(&[]).is_ok());
        assert!(refuse_custodial_tsi(&[]).is_ok());
        assert!(refuse_custodial_tsi(&[1u8; 32]).is_err());
        assert!(refuse_custodial_secrets(&[secret("a", 1)]).is_err());
    }
}

/// The refusal for a managed database block (ADR-058, tenant side, amendment 3). The database
/// path is not enabled on this Agent, so a spec or a push-path request that sets field 19 is
/// refused, and nothing is created or stored.
pub fn refuse_database_block(database: Option<&crate::proto::DatabaseBlock>) -> Result<(), String> {
    match database {
        None => Ok(()),
        Some(_) => Err(
            "this DeployRequest carries a managed database block (ADR-058): the database path \
             is not enabled on this Agent, so nothing was created"
                .into(),
        ),
    }
}

#[cfg(test)]
mod database_block_tests {
    use super::*;

    #[test]
    fn a_database_block_is_refused_by_default_and_absent_passes() {
        assert!(refuse_database_block(None).is_ok());
        let block = crate::proto::DatabaseBlock::default();
        assert!(refuse_database_block(Some(&block)).is_err());
    }
}
