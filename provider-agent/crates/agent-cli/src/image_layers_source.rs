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

    /// LY11a: only a part that was read and then turned out wrong could end the deployment, and a
    /// mailbox's answer never does. Every lookup that yields no usable part is a retry, so the start
    /// limit (LY11) is the only end. The reason of an invalid part is kept for the log.
    pub(crate) fn part_from_lookup(
        lookup: Result<LayersLookup, String>,
    ) -> Result<agent_chain::image_layers_part::LayersPart, SourceError> {
        match lookup {
            Ok(LayersLookup::Found(part)) => Ok(part),
            Ok(LayersLookup::Absent) => Err(SourceError::Retry(
                "no image-layers part for this lease yet".to_string(),
            )),
            Ok(LayersLookup::Invalid(reason)) => Err(SourceError::Retry(format!(
                "the image-layers part is not usable yet: {reason}"
            ))),
            Err(error) => Err(SourceError::Retry(format!(
                "the image-layers part could not be read yet: {error}"
            ))),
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
        let lookup = delivery
            .fetch_layers_part(lease, provider)
            .await
            .map_err(|error| error.to_string());
        let part = Self::part_from_lookup(lookup)?;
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

/// A source factory that asks the factory set later (the delivery component is built after the
/// spec handler that needs the layers). Until it is set, a deployment waits (`Retry`).
pub struct SlotFactory {
    pub slot: Arc<std::sync::OnceLock<Arc<dyn LayerSourceFactory>>>,
}

impl LayerSourceFactory for SlotFactory {
    fn sources_for(
        &self,
        tenant: TenantAccount,
        lease: u64,
    ) -> Result<Vec<SourceRef>, SourceError> {
        match self.slot.get() {
            Some(factory) => factory.sources_for(tenant, lease),
            None => Err(SourceError::Retry(
                "the image layers source is not ready yet".to_string(),
            )),
        }
    }
}

/// ADR-077 field 17 for an ordinary deploy: the lease's layers are fetched through the same
/// fetch the functions use (same factory, limits and retries), then pulled from this Agent's own
/// mirror. The reference returned is what the container is created from.
pub struct OrdinaryImagePrepare {
    fetch: Arc<dyn agent_core::function_tie::FunctionImageFetch>,
    pull: agent_executor::function_target::DockerFunctionPull,
}

impl OrdinaryImagePrepare {
    pub fn new(
        fetch: Arc<dyn agent_core::function_tie::FunctionImageFetch>,
        pull: agent_executor::function_target::DockerFunctionPull,
    ) -> Self {
        Self { fetch, pull }
    }
}

#[async_trait::async_trait]
impl agent_api::specdelivery::ImageLayersPrepare for OrdinaryImagePrepare {
    async fn prepare(
        &self,
        tenant: TenantAccount,
        lease_id: u64,
        manifest_digest: &str,
    ) -> Result<String, String> {
        use agent_core::function_tie::FunctionFetchError;
        // The fetch blocks, so it runs off the runtime's workers.
        let fetch = Arc::clone(&self.fetch);
        let digest = manifest_digest.to_string();
        let fetched = tokio::task::spawn_blocking(move || {
            fetch.fetch_for_function(tenant, lease_id, &digest)
        })
        .await
        .map_err(|_| "the image layers fetch stopped".to_string())?;
        match fetched {
            Ok(()) => {}
            Err(FunctionFetchError::NotYet(reason)) => {
                return Err(format!(
                    "the image layers are not here yet, tried again: {reason}"
                ))
            }
            Err(FunctionFetchError::Refused(reason)) => {
                return Err(format!("the image layers are refused: {reason}"))
            }
            Err(FunctionFetchError::LeaseEnded) => {
                return Err("the lease ended before its image layers arrived".to_string())
            }
        }
        self.pull
            .pull_reference(tenant, lease_id, manifest_digest)
            .await
            .map_err(|error| match error {
                agent_api::functionsweep::PullError::Failed(reason)
                | agent_api::functionsweep::PullError::Mismatch(reason)
                | agent_api::functionsweep::PullError::Unavailable(reason) => reason,
            })
    }
}

#[cfg(test)]
mod ly11a_tests {
    use super::*;

    #[test]
    fn a_mailbox_answer_that_is_not_a_usable_part_is_always_a_retry() {
        for lookup in [
            Ok(LayersLookup::Absent),
            Ok(LayersLookup::Invalid(
                "the layer part does not open for this lease".into(),
            )),
            Err("the mailbox did not answer".to_string()),
        ] {
            match StorageLayerFactory::part_from_lookup(lookup) {
                Err(SourceError::Retry(_)) => {}
                other => panic!("expected a retry, got {:?}", other.err()),
            }
        }
    }
}
