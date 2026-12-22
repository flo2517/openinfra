//! The tenant's ingress declaration, as a gateway checks it (ADR-069 Amendment 2
//! §2 and §3, steps 1 to 3). The gateway is Go; this module is the Rust mirror,
//! checked against the same vector, so both sides read one format.

use crate::composite::{self, CompositeError};

/// Composite-signature context of the declaration.
pub const INGRESS_CONTEXT: &str = "openinfra/gateway-ingress/v1";

const SUFFIX_LEN: usize = 16;
const MAX_LABEL: usize = 63;
const MAX_GATEWAYS: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum IngressError {
    #[error("ingress declaration refused: {0}")]
    Refused(&'static str),
    #[error("ingress signature: {0}")]
    Signature(#[from] CompositeError),
}

/// The fields a tenant signs. The composite key and the signature travel beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressDeclaration {
    pub label: String,
    pub suffix: [u8; SUFFIX_LEN],
    pub lease: u64,
    pub port: u16,
    pub genesis: [u8; 32],
    pub account: [u8; 32],
    pub gateways: Vec<[u8; 32]>,
    pub revision: u64,
    pub expiry: u64,
    pub composite_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Hash tag that separates the suffix from every other use of the key (GR4).
const SUFFIX_TAG: &[u8] = b"openinfra/gateway-ingress-suffix/v1\0";

/// The first 128 bits of the BLAKE2b-256 of a tag, the composite public key and
/// the label (ADR-069 Amendment 2 §5, GR4). Must match the Go encoding.
pub fn suffix_of(composite_public: &[u8], label: &str) -> [u8; SUFFIX_LEN] {
    let mut b = Vec::new();
    b.extend_from_slice(SUFFIX_TAG);
    b.extend_from_slice(composite_public);
    b.push(label.len() as u8);
    b.extend_from_slice(label.as_bytes());
    let h = composite::short_id_of_bytes(&b);
    let mut s = [0u8; SUFFIX_LEN];
    s.copy_from_slice(&h[..SUFFIX_LEN]);
    s
}

/// The label rules of ADR-069 Amendment 2 §5 (GR5), the same as the Go side.
pub fn valid_label(label: &str) -> bool {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > MAX_LABEL {
        return false;
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    {
        return false;
    }
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    !(b.len() >= 4 && b[2] == b'-' && b[3] == b'-')
}

impl IngressDeclaration {
    /// The canonical bytes the tenant signs. Must match the Go encoding byte for byte.
    pub fn message(&self) -> Result<Vec<u8>, IngressError> {
        if !valid_label(&self.label) {
            return Err(IngressError::Refused("label"));
        }
        let label = self.label.as_bytes();
        if self.gateways.is_empty() || self.gateways.len() > MAX_GATEWAYS {
            return Err(IngressError::Refused("gateway count"));
        }
        if self.gateways.windows(2).any(|w| w[0] >= w[1]) {
            return Err(IngressError::Refused("gateways not sorted and unique"));
        }
        let mut b = Vec::new();
        b.push(label.len() as u8);
        b.extend_from_slice(label);
        b.extend_from_slice(&self.suffix);
        b.extend_from_slice(&self.lease.to_be_bytes());
        b.extend_from_slice(&self.port.to_be_bytes());
        b.extend_from_slice(&self.genesis);
        b.extend_from_slice(&self.account);
        b.extend_from_slice(&(self.gateways.len() as u16).to_be_bytes());
        for g in &self.gateways {
            b.extend_from_slice(g);
        }
        b.extend_from_slice(&self.revision.to_be_bytes());
        b.extend_from_slice(&self.expiry.to_be_bytes());
        Ok(b)
    }

    /// Steps 1 to 3 of ADR-069 Amendment 2 §3: the key binds to the account and
    /// the suffix, and the signature verifies over the declaration.
    pub fn verify(&self) -> Result<(), IngressError> {
        composite::ParamSet::of_public_key(&self.composite_key)?;
        if self.composite_key.len() < 32 || self.composite_key[..32] != self.account {
            return Err(IngressError::Refused(
                "the key's Ed25519 half is not the tenant account",
            ));
        }
        if suffix_of(&self.composite_key, &self.label) != self.suffix {
            return Err(IngressError::Refused(
                "the route suffix does not match the key",
            ));
        }
        let msg = self.message()?;
        composite::verify(&self.composite_key, INGRESS_CONTEXT, &msg, &self.signature)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vector {
        composite_key: String,
        label: String,
        suffix: String,
        lease: u64,
        port: u16,
        genesis: String,
        account: String,
        gateways: Vec<String>,
        revision: u64,
        expiry: u64,
        message: String,
        signature: String,
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    fn from_vector() -> (Vector, IngressDeclaration) {
        let v: Vector = serde_json::from_str(include_str!("../testdata/ingress-go.json")).unwrap();
        let mut suffix = [0u8; SUFFIX_LEN];
        suffix.copy_from_slice(&unhex(&v.suffix));
        let d = IngressDeclaration {
            label: v.label.clone(),
            suffix,
            lease: v.lease,
            port: v.port,
            genesis: arr32(&v.genesis),
            account: arr32(&v.account),
            gateways: v.gateways.iter().map(|g| arr32(g)).collect(),
            revision: v.revision,
            expiry: v.expiry,
            composite_key: unhex(&v.composite_key),
            signature: unhex(&v.signature),
        };
        (v, d)
    }

    /// The Go-signed declaration verifies in Rust, and its bytes match Go's exactly.
    #[test]
    fn verifies_the_go_ingress_vector() {
        let (v, d) = from_vector();
        assert_eq!(
            d.message().unwrap(),
            unhex(&v.message),
            "the message encoding differs from Go"
        );
        d.verify().expect("the Go declaration verifies in Rust");
    }

    #[test]
    fn hostile_labels_are_refused() {
        for l in [
            "-shop",
            "shop-",
            "xn--bank",
            "ab--cd",
            "Shop",
            "bank login",
            "",
        ] {
            assert!(!valid_label(l), "label {l:?} accepted");
        }
        for l in ["shop", "a-b", "shop-2", "a--b"] {
            assert!(valid_label(l), "label {l:?} refused");
        }
    }

    #[test]
    fn a_changed_revision_is_refused() {
        let (_, mut d) = from_vector();
        d.revision += 1;
        assert!(d.verify().is_err());
    }

    #[test]
    fn a_suffix_not_derived_from_the_key_is_refused() {
        let (_, mut d) = from_vector();
        d.suffix[0] ^= 1;
        assert!(matches!(d.verify(), Err(IngressError::Refused(_))));
    }

    #[test]
    fn an_account_that_is_not_the_keys_ed25519_half_is_refused() {
        let (_, mut d) = from_vector();
        d.account[0] ^= 1;
        assert!(matches!(d.verify(), Err(IngressError::Refused(_))));
    }

    #[test]
    fn an_unsorted_gateway_list_is_refused() {
        let (_, mut d) = from_vector();
        d.gateways = vec![[9u8; 32], [5u8; 32]];
        assert!(matches!(d.message(), Err(IngressError::Refused(_))));
    }
}
