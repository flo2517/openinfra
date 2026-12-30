use crate::service::FullBackend;
use jsonrpsee::RpcModule;
use openinfra_runtime::interface::{AccountId, Nonce, OpaqueBlock};
use polkadot_sdk::{
    sc_transaction_pool_api::TransactionPool,
    sp_blockchain::{Error as BlockchainError, HeaderBackend, HeaderMetadata},
    *,
};
use std::sync::Arc;

type Hash = <OpaqueBlock as sp_runtime::traits::Block>::Hash;
type BlockNumber = sp_runtime::traits::NumberFor<OpaqueBlock>;

/// The voter's own view (`grandpa_roundState`): the number of the present list of
/// voters is read there before governance adopts it (ADR-085).
type Grandpa = sc_consensus_grandpa_rpc::Grandpa<
    sc_consensus_grandpa::SharedAuthoritySet<Hash, BlockNumber>,
    sc_consensus_grandpa::SharedVoterState,
    OpaqueBlock,
    sc_consensus_grandpa::FinalityProofProvider<FullBackend, OpaqueBlock>,
>;

pub struct FullDeps<C, P> {
    pub client: Arc<C>,
    pub pool: Arc<P>,
    pub grandpa: Grandpa,
}

pub fn create_full<C, P>(
    deps: FullDeps<C, P>,
) -> Result<RpcModule<()>, Box<dyn std::error::Error + Send + Sync>>
where
    C: Send
        + Sync
        + 'static
        + sp_api::ProvideRuntimeApi<OpaqueBlock>
        + HeaderBackend<OpaqueBlock>
        + HeaderMetadata<OpaqueBlock, Error = BlockchainError>,
    C::Api: sp_block_builder::BlockBuilder<OpaqueBlock>,
    C::Api: substrate_frame_rpc_system::AccountNonceApi<OpaqueBlock, AccountId, Nonce>,
    P: TransactionPool + 'static,
{
    use polkadot_sdk::sc_consensus_grandpa_rpc::GrandpaApiServer;
    use polkadot_sdk::substrate_frame_rpc_system::{System, SystemApiServer};
    let mut module = RpcModule::new(());
    module.merge(System::new(deps.client, deps.pool).into_rpc())?;
    module.merge(deps.grandpa.into_rpc())?;
    Ok(module)
}
