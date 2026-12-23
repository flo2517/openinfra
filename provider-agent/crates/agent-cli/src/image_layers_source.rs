//! ADR-077 storage source for the image layers: one source factory per Agent, asked once per
//! deployment. For each lease it reads the lease's image-layers part from the mailbox (LY1,
//! LY9, LY10 are checked by the delivery component), checks each node's address and takes its
//! key from the finalized provider registry, and opens the holders' reads under the part's
//! grant. Nothing is kept between leases: the sources are built per fetch and dropped with it.

use std::sync::Arc;

use agent_chain::delivery::LayersLookup;
use agent_chain::delivery::SpecDelivery;
use agent_core::layer_fetch::{LayerSourceFactory, SourceError, SourceRef};
use agent_core::TenantAccount;
use agent_storage::client::NodeTarget;
use agent_storage::reader::{
    decode_read_grant, ed25519_client_identity, lease_image_sources, Locator, ReadTimeouts,
    IMAGE_READ_BUDGET,
};

/// The storage source for one Agent. Built once at start-up when the storage switch is on.
pub struct StorageLayerFactory {
    /// `None` when this Agent has no delivery component (no encryption key): every deployment
    /// is then refused, with that reason.
    delivery: Option<Arc<SpecDelivery>>,
    verifier: Option<Arc<dyn agent_chain::ChainVerifier>>,
    /// The Agent's account; `None` when there is no chain, so every deployment is refused.
    provider: Option<[u8; 32]>,
    seed: [u8; 32],
    runtime: tokio::runtime::Handle,
}

impl StorageLayerFactory {
    pub fn new(
        delivery: Option<Arc<SpecDelivery>>,
        verifier: Option<Arc<dyn agent_chain::ChainVerifier>>,
        provider: Option<[u8; 32]>,
        seed: [u8; 32],
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            delivery,
            verifier,
            provider,
            seed,
            runtime,
        }
    }

    /// One deployment's sources. A mailbox that does not answer, or a part not published yet, is
    /// `Retry` (LY11). An invalid or refused part is `Refuse`, and the reason names the rule.
    async fn sources(&self, lease: u64) -> Result<Vec<SourceRef>, SourceError> {
        let retry = |reason: &str| SourceError::Retry(reason.to_string());
        let refuse = |reason: &str| SourceError::Refuse(reason.to_string());
        let delivery = self.delivery.as_ref().ok_or_else(|| {
            refuse("this Agent has no delivery component, so no image-layers part can be read")
        })?;
        let verifier = self.verifier.as_ref().ok_or_else(|| {
            refuse("this Agent has no chain, so no image-layers part can be read")
        })?;
        let provider = self.provider.ok_or_else(|| {
            refuse("this Agent has no chain account, so no image-layers part can be read")
        })?;
        let part = match delivery.fetch_layers_part(lease, provider).await {
            Ok(LayersLookup::Found(part)) => part,
            Ok(LayersLookup::Absent) => {
                return Err(retry("no image-layers part for this lease yet"))
            }
            Ok(LayersLookup::Invalid(reason)) => return Err(SourceError::Refuse(reason)),
            Err(_) => return Err(retry("the image-layers part could not be read yet")),
        };
        if part.nodes.is_empty() {
            return Err(refuse(
                "the lease's image-layers part names no storage node",
            ));
        }
        let grant = decode_read_grant(&part.grant).map_err(SourceError::Refuse)?;
        let mut nodes = Vec::with_capacity(part.nodes.len());
        for node in &part.nodes {
            let address = agent_chain::storage_node_key::check_node_address(&node.address)
                .map_err(SourceError::Refuse)?;
            let public_key = match agent_chain::storage_node_key::storage_node_key(
                verifier.as_ref(),
                &node.account,
            )
            .await
            {
                Ok(key) => key,
                Err(agent_chain::storage_node_key::NodeKeyError::Chain) => {
                    return Err(retry("the storage node's key could not be read yet"))
                }
                Err(_) => {
                    return Err(refuse(
                        "a storage node in the part is not in the finalized registry",
                    ))
                }
            };
            nodes.push(NodeTarget {
                address: address.to_string(),
                public_key,
            });
        }
        let locators = part
            .layers
            .iter()
            .map(|layer| {
                (
                    layer.digest.clone(),
                    Locator {
                        blob: layer.blob,
                        key: layer.key.clone(),
                        object_id: layer.object_id,
                        size: layer.size,
                    },
                )
            })
            .collect();
        let identity = ed25519_client_identity(&self.seed).map_err(SourceError::Refuse)?;
        Ok(lease_image_sources(
            nodes,
            &identity,
            grant,
            &locators,
            IMAGE_READ_BUDGET,
            ReadTimeouts::default(),
            self.runtime.clone(),
        ))
    }
}

impl LayerSourceFactory for StorageLayerFactory {
    fn sources_for(
        &self,
        _tenant: TenantAccount,
        lease: u64,
    ) -> Result<Vec<SourceRef>, SourceError> {
        // The fetch runs on a blocking thread, and the part is read on the runtime. The scoped
        // thread is outside the runtime, so block_on there cannot nest.
        std::thread::scope(|scope| {
            scope
                .spawn(|| self.runtime.block_on(self.sources(lease)))
                .join()
                .map_err(|_| {
                    SourceError::Retry("the image-layers part lookup stopped".to_string())
                })?
        })
    }
}
