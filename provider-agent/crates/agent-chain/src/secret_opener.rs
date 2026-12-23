//! ADR-051 §4 step 4: the Agent's real envelope opener. A SecretUpdate is sealed
//! to the provider's X-Wing key (ADR-045 §3 HPKE, info from
//! `agent_core::secret_update::info`). This type opens it with the provider's
//! private key and returns the plaintext value, and nothing else.
//!
//! Errors are opaque ([`agent_core::secret_rotation::Failed`]): a failed open
//! never reveals why, so it cannot leak a value or a tampering oracle.

use agent_core::secret_rotation::{EnvelopeOpener, Failed};

use crate::hybridkem::{self, PrivateKey};

/// Opens SecretUpdate envelopes with the provider's X-Wing private key.
pub struct ProviderEnvelopeOpener {
    key: PrivateKey,
    previous: Option<PrivateKey>,
}

impl ProviderEnvelopeOpener {
    /// Wrap the provider's encryption private key (the one whose public half is
    /// published on chain with `set_encryption_key`).
    pub fn new(key: PrivateKey) -> Self {
        Self {
            key,
            previous: None,
        }
    }

    /// Also try the key replaced by the last rotation, for what was sealed
    /// before the new one was published.
    pub fn with_previous(mut self, previous: Option<PrivateKey>) -> Self {
        self.previous = previous;
        self
    }
}

impl EnvelopeOpener for ProviderEnvelopeOpener {
    fn open(&self, info: &[u8], envelope: &[u8]) -> Result<Vec<u8>, Failed> {
        hybridkem::open(&self.key, info, envelope)
            .or_else(|error| match &self.previous {
                Some(previous) => hybridkem::open(previous, info, envelope),
                None => Err(error),
            })
            .map_err(|_| Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::secret_update;

    const GENESIS: [u8; 32] = [0x11; 32];

    fn sealed_to(info: &[u8], plaintext: &[u8]) -> (ProviderEnvelopeOpener, Vec<u8>) {
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let envelope = hybridkem::seal(&public, info, plaintext).unwrap();
        (ProviderEnvelopeOpener::new(private), envelope)
    }

    #[test]
    fn opens_an_update_sealed_for_its_lease_secret_and_version() {
        let sid = secret_update::secret_id("db-password");
        let info = secret_update::info(&GENESIS, 7, &sid, 3);
        let (opener, envelope) = sealed_to(&info, b"the-value");
        assert_eq!(opener.open(&info, &envelope).unwrap(), b"the-value");
    }

    #[test]
    fn an_update_does_not_open_under_another_lease_secret_version_or_genesis() {
        let sid = secret_update::secret_id("db-password");
        let info = secret_update::info(&GENESIS, 7, &sid, 3);
        let (opener, envelope) = sealed_to(&info, b"the-value");
        let mut other_genesis = GENESIS;
        other_genesis[0] ^= 1;
        for wrong in [
            secret_update::info(&GENESIS, 8, &sid, 3),
            secret_update::info(&GENESIS, 7, &secret_update::secret_id("other"), 3),
            secret_update::info(&GENESIS, 7, &sid, 4),
            secret_update::info(&other_genesis, 7, &sid, 3),
        ] {
            assert!(opener.open(&wrong, &envelope).is_err());
        }
    }

    #[test]
    fn a_tampered_envelope_does_not_open() {
        let sid = secret_update::secret_id("db-password");
        let info = secret_update::info(&GENESIS, 7, &sid, 3);
        let (opener, mut envelope) = sealed_to(&info, b"the-value");
        let last = envelope.len() - 1;
        envelope[last] ^= 1;
        assert!(opener.open(&info, &envelope).is_err());
    }

    #[test]
    fn a_failed_open_is_an_opaque_error() {
        let sid = secret_update::secret_id("db-password");
        let info = secret_update::info(&GENESIS, 7, &sid, 3);
        let (opener, _) = sealed_to(&info, b"the-value");
        assert_eq!(opener.open(&info, b"short"), Err(Failed));
    }
}
