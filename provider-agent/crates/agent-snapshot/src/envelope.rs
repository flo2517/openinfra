//! The sealed mailbox envelope of a snapshot order (ADR-057 Amendment 4, the order
//! mailbox proposal in /mnt/project-files/snapshot/order-mailbox-proposal.md).
//!
//! The signed order is sealed to the provider's X-Wing key (ADR-045 §3 HPKE), like a
//! SecretUpdate, but with its own domain prefixes. An order therefore never opens or
//! verifies as another message type: the HPKE info, the composite context and the
//! signed digest all differ from the SecretUpdate's.

use agent_chain::hybridkem::{self, PrivateKey};

/// NUL-terminated domain prefix of the HPKE info of an order envelope.
pub const INFO_PREFIX: &[u8] = b"openinfra-snapshot-order-mailbox-v1\0";
/// NUL-terminated domain prefix of the order's signed digest.
pub const SIG_PREFIX: &[u8] = b"openinfra-snapshot-order-sig-v1\0";
/// The composite signature's surface context for an order.
pub const COMPOSITE_CONTEXT: &str = "openinfra/snapshot-order/v1";

/// The HPKE info of one order envelope: the chain, the lease and the sequence.
pub fn info(genesis: &[u8; 32], lease_id: u64, sequence: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(INFO_PREFIX.len() + 32 + 16);
    out.extend_from_slice(INFO_PREFIX);
    out.extend_from_slice(genesis);
    out.extend_from_slice(&lease_id.to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    out
}

/// A failed open. It carries no reason, so a failure reveals nothing.
#[derive(Debug, PartialEq, Eq)]
pub struct OpenFailed;

/// Opens an order envelope with the provider's key.
pub fn open(key: &PrivateKey, info: &[u8], envelope: &[u8]) -> Result<Vec<u8>, OpenFailed> {
    hybridkem::open(key, info, envelope).map_err(|_| OpenFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::secret_update;

    const GENESIS: [u8; 32] = [1; 32];

    #[test]
    fn the_order_info_is_not_the_secret_update_info_for_the_same_inputs() {
        let sid = secret_update::secret_id("db-password");
        let order = info(&GENESIS, 7, 3);
        let secret = secret_update::info(&GENESIS, 7, &sid, 3);
        assert_ne!(order, secret);
        assert!(order.starts_with(INFO_PREFIX));
        assert!(!order.starts_with(b"openinfra-secret-update-v1\0"));
    }

    #[test]
    fn the_order_signature_prefix_and_context_differ_from_the_secret_update() {
        assert_ne!(SIG_PREFIX, b"openinfra-secret-update-sig-v1\0".as_slice());
        assert_ne!(COMPOSITE_CONTEXT, secret_update::COMPOSITE_CONTEXT);
    }

    #[test]
    fn an_order_envelope_opens_only_with_its_own_info() {
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let order_info = info(&GENESIS, 7, 3);
        let sealed = hybridkem::seal(&public, &order_info, b"signed order").unwrap();
        assert_eq!(
            open(&private, &order_info, &sealed).unwrap(),
            b"signed order"
        );
        // Another sequence, another lease, another chain, and the secret's info: all refused.
        assert!(open(&private, &info(&GENESIS, 7, 4), &sealed).is_err());
        assert!(open(&private, &info(&GENESIS, 8, 3), &sealed).is_err());
        assert!(open(&private, &info(&[2; 32], 7, 3), &sealed).is_err());
        let sid = secret_update::secret_id("db-password");
        assert!(open(
            &private,
            &secret_update::info(&GENESIS, 7, &sid, 3),
            &sealed
        )
        .is_err());
    }
}
