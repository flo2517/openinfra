//! ADR-051 §4 (stage 2): the per-lease context of one secret-sync round.
//!
//! Each lease has its own TSI public key, so a round is built per lease: the
//! Agent checks the chain's genesis against its configured one, takes the
//! finalized head, and reads the lease's rotation binding from local state. A
//! lease whose binding carries no TSI key cannot rotate, and it is reported
//! as such, never silently skipped.
//!
//! Only public facts come from the chain (genesis hash, finalized head). The
//! mailbox locators are NOT read here: the sync loop reads them from the
//! lease's on-chain delivery locators each round (the chain is the authority).

use agent_core::local_state::RotationBinding;
use agent_core::secret_rotation::Context;

use crate::verifier::ChainVerifier;

/// The two chain facts a round needs. Blanket-implemented for every
/// [`ChainVerifier`], so the production sources serve it directly, and tests
/// can supply a small fake.
#[allow(async_fn_in_trait)]
pub trait ChainFacts: Send + Sync {
    /// The finalized head's block number.
    async fn finalized_head_number(&self) -> Result<u64, String>;
    /// The genesis hash the chain is bound to, when the source knows it.
    fn genesis(&self) -> Option<[u8; 32]>;
}

impl<T: ChainVerifier> ChainFacts for T {
    async fn finalized_head_number(&self) -> Result<u64, String> {
        ChainVerifier::finalized_head(self)
            .await
            .map(|head| head.number)
            .map_err(|error| error.to_string())
    }

    fn genesis(&self) -> Option<[u8; 32]> {
        ChainVerifier::genesis_hash(self)
    }
}

/// One lease's round context, owned so it can outlive the chain read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRound {
    pub lease_id: u64,
    pub genesis: [u8; 32],
    pub tsi_public_key: Vec<u8>,
    pub finalized_head: u64,
}

impl LeaseRound {
    /// The borrowed [`Context`] the acceptance and sync functions take.
    pub fn context(&self) -> Context<'_> {
        Context {
            genesis: self.genesis,
            tsi_public_key: &self.tsi_public_key,
            finalized_head: self.finalized_head,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoundError {
    /// The lease was deployed without a TSI key, so it cannot rotate.
    #[error("lease {0} has no TSI key in its rotation binding: it cannot rotate")]
    NoTsiKey(u64),
    /// The chain reports no genesis, so the binding cannot be checked.
    #[error("the chain reports no genesis hash: refusing to sync lease {0}")]
    GenesisUnknown(u64),
    /// The chain's genesis is not the one this Agent is configured for.
    #[error("the chain's genesis differs from the configured one: refusing to sync lease {0}")]
    GenesisMismatch(u64),
    /// The chain read failed.
    #[error("chain read failed for lease {lease}: {reason}")]
    Chain { lease: u64, reason: String },
}

/// Build one lease's round context. Refuses on any mismatch; never guesses.
pub async fn lease_round<C: ChainFacts + ?Sized>(
    chain: &C,
    configured_genesis: [u8; 32],
    lease_id: u64,
    binding: &RotationBinding,
) -> Result<LeaseRound, RoundError> {
    if binding.tsi_public_key.is_empty() {
        return Err(RoundError::NoTsiKey(lease_id));
    }
    let genesis = chain.genesis().ok_or(RoundError::GenesisUnknown(lease_id))?;
    if genesis != configured_genesis {
        return Err(RoundError::GenesisMismatch(lease_id));
    }
    let finalized_head = chain
        .finalized_head_number()
        .await
        .map_err(|reason| RoundError::Chain { lease: lease_id, reason })?;
    Ok(LeaseRound {
        lease_id,
        genesis,
        tsi_public_key: binding.tsi_public_key.clone(),
        finalized_head,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeChain {
        genesis: Option<[u8; 32]>,
        head: Result<u64, String>,
    }

    impl ChainFacts for FakeChain {
        async fn finalized_head_number(&self) -> Result<u64, String> {
            self.head.clone()
        }
        fn genesis(&self) -> Option<[u8; 32]> {
            self.genesis
        }
    }

    const GENESIS: [u8; 32] = [9; 32];

    fn binding(key: &[u8]) -> RotationBinding {
        RotationBinding {
            tsi_public_key: key.to_vec(),
            secret_names: vec!["db".to_string()],
        }
    }

    fn chain(genesis: Option<[u8; 32]>, head: Result<u64, String>) -> FakeChain {
        FakeChain { genesis, head }
    }

    #[tokio::test]
    async fn builds_the_context_for_one_lease() {
        let round = lease_round(&chain(Some(GENESIS), Ok(42)), GENESIS, 7, &binding(&[1, 2]))
            .await
            .expect("round");
        assert_eq!(round.lease_id, 7);
        assert_eq!(round.finalized_head, 42);
        let context = round.context();
        assert_eq!(context.genesis, GENESIS);
        assert_eq!(context.tsi_public_key, &[1, 2]);
        assert_eq!(context.finalized_head, 42);
    }

    #[tokio::test]
    async fn refuses_a_lease_without_a_tsi_key() {
        let error = lease_round(&chain(Some(GENESIS), Ok(1)), GENESIS, 7, &binding(&[]))
            .await
            .unwrap_err();
        assert_eq!(error, RoundError::NoTsiKey(7));
    }

    #[tokio::test]
    async fn refuses_a_genesis_that_is_unknown_or_different() {
        let unknown = lease_round(&chain(None, Ok(1)), GENESIS, 7, &binding(&[1]))
            .await
            .unwrap_err();
        assert_eq!(unknown, RoundError::GenesisUnknown(7));
        let other = lease_round(&chain(Some([8; 32]), Ok(1)), GENESIS, 7, &binding(&[1]))
            .await
            .unwrap_err();
        assert_eq!(other, RoundError::GenesisMismatch(7));
    }

    #[tokio::test]
    async fn a_failed_head_read_is_a_per_lease_error() {
        let error = lease_round(
            &chain(Some(GENESIS), Err("node down".into())),
            GENESIS,
            7,
            &binding(&[1]),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, RoundError::Chain { lease: 7, .. }));
    }
}
