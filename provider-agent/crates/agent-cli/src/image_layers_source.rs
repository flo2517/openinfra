//! ADR-077 storage source for the image layers: one source factory per Agent, asked once per
//! deployment. For each lease it reads the lease's image-layers part from the mailbox (LY1,
//! LY9, LY10 are checked by the delivery component), checks each node's address and takes its
//! key from the finalized provider registry, and opens the holders' reads under the part's
//! grant. Nothing is kept between leases: the sources are built per fetch and dropped with it.

use std::sync::Arc;

use agent_chain::delivery::SpecDelivery;
use agent_core::layer_fetch::{LayerSourceFactory, SourceRef};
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

    /// One deployment's sources. Every refusal names its own reason.
    async fn sources(&self, lease: u64) -> Result<Vec<SourceRef>, String> {
        let delivery = self
            .delivery
            .as_ref()
            .ok_or("this Agent has no delivery component, so no image-layers part can be read")?;
        let verifier = self
            .verifier
            .as_ref()
            .ok_or("this Agent has no chain, so no image-layers part can be read")?;
        // A part that is absent, expired, or not for this Agent's live lease is refused here.
        // No other source is tried for it.
        let provider = self
            .provider
            .ok_or("this Agent has no chain account, so no image-layers part can be read")?;
        let part = delivery
            .fetch_layers_part(lease, provider)
            .await
            .map_err(|error| format!("the lease's image-layers part could not be read: {error}"))?
            .ok_or("no image-layers part for this lease, or it has expired")?;
        if part.nodes.is_empty() {
            return Err("the lease's image-layers part names no storage node".to_string());
        }
        let grant = decode_read_grant(&part.grant)?;
        let mut nodes = Vec::with_capacity(part.nodes.len());
        for node in &part.nodes {
            let address = agent_chain::storage_node_key::check_node_address(&node.address)?;
            let public_key =
                agent_chain::storage_node_key::storage_node_key(verifier.as_ref(), &node.account)
                    .await
                    .map_err(|_| {
                        "a storage node in the part is not in the finalized registry".to_string()
                    })?;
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
        let identity = ed25519_client_identity(&self.seed)?;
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
    fn sources_for(&self, _tenant: TenantAccount, lease: u64) -> Result<Vec<SourceRef>, String> {
        // The fetch runs on a blocking thread, and the part is read on the runtime. The scoped
        // thread is outside the runtime, so block_on there cannot nest.
        std::thread::scope(|scope| {
            scope
                .spawn(|| self.runtime.block_on(self.sources(lease)))
                .join()
                .map_err(|_| "the image-layers part lookup stopped".to_string())?
        })
    }
}
