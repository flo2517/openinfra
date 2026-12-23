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

/// IL6, IL7, IL8: an ordinary deploy's layers are fetched aside, one lease at a time. A prepare
/// that is not finished says try later at once, so the pull watcher is never held. A final refusal
/// is remembered per lease and never fetched again. A not-yet waits longer each time.
pub struct OrdinaryImagePrepare {
    fetch: Arc<dyn agent_core::function_tie::FunctionImageFetch>,
    pull: Arc<agent_executor::function_target::DockerFunctionPull>,
    records: Arc<std::sync::RwLock<agent_core::lease_layers::LeaseLayers>>,
    mirror: String,
    blob_dir: std::path::PathBuf,
    state: Arc<std::sync::Mutex<PrepareState>>,
}

#[derive(Default)]
struct PrepareState {
    /// Fetched and pulled: the reference to deploy, for the digest it was fetched for.
    ready: std::collections::BTreeMap<u64, (String, String)>,
    /// A final refusal: the digest and the reason. Not fetched again.
    refused: std::collections::BTreeMap<u64, (String, String)>,
    /// Being fetched now.
    running: std::collections::BTreeSet<u64>,
    /// Not here yet: the earliest time to try again, and how many tries have said so.
    waiting: std::collections::BTreeMap<u64, (std::time::Instant, u32)>,
}

/// The wait after the n-th "not yet", doubling from 15 s and capped at 10 min (as the functions).
fn not_yet_wait(tries: u32) -> std::time::Duration {
    let secs = 15u64.saturating_mul(1u64 << tries.min(10)).min(600);
    std::time::Duration::from_secs(secs)
}

impl OrdinaryImagePrepare {
    pub fn new(
        fetch: Arc<dyn agent_core::function_tie::FunctionImageFetch>,
        pull: agent_executor::function_target::DockerFunctionPull,
        records: Arc<std::sync::RwLock<agent_core::lease_layers::LeaseLayers>>,
        mirror: String,
        blob_dir: std::path::PathBuf,
    ) -> Self {
        Self {
            fetch,
            pull: Arc::new(pull),
            records,
            mirror,
            blob_dir,
            state: Arc::new(std::sync::Mutex::new(PrepareState::default())),
        }
    }

    /// Gives a lease's layers back: its references go pending, and blobs no live lease needs are
    /// deleted (the same as the executor's lease end, without a Docker call).
    fn end_layers(&self, lease_id: u64) {
        let ended = match self.records.write() {
            Ok(mut guard) => guard.end_lease_number(lease_id, &self.mirror),
            Err(_) => return,
        };
        let in_use = match self.records.read() {
            Ok(guard) => guard.digests_in_use(),
            Err(_) => return,
        };
        agent_core::layer_fetch::remove_unused_blobs(&self.blob_dir, &ended.blobs, &in_use);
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
        let now = std::time::Instant::now();
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "the image layers state is unavailable".to_string())?;
            if let Some((digest, reference)) = state.ready.get(&lease_id) {
                if digest == manifest_digest {
                    return Ok(reference.clone());
                }
            }
            if let Some((digest, reason)) = state.refused.get(&lease_id) {
                if digest == manifest_digest {
                    return Err(format!("the image layers are refused: {reason}"));
                }
            }
            if state.running.contains(&lease_id) {
                return Err("the image layers are being fetched, tried again".to_string());
            }
            if let Some((next, _)) = state.waiting.get(&lease_id) {
                if *next > now {
                    return Err("the image layers are not here yet, tried again".to_string());
                }
            }
            state.running.insert(lease_id);
        }
        // IL6: the fetch and the pull run aside; this call returns at once.
        let fetch = Arc::clone(&self.fetch);
        let pull = Arc::clone(&self.pull);
        let state = Arc::clone(&self.state);
        let digest = manifest_digest.to_string();
        let records = Arc::clone(&self.records);
        let mirror = self.mirror.clone();
        let blob_dir = self.blob_dir.clone();
        tokio::spawn(async move {
            let fetched = {
                let digest = digest.clone();
                tokio::task::spawn_blocking(move || {
                    fetch.fetch_for_function(tenant, lease_id, &digest)
                })
                .await
            };
            let outcome: Result<String, Result<String, String>> = match fetched {
                Ok(Ok(())) => pull
                    .pull_reference(tenant, lease_id, &digest)
                    .await
                    .map_err(|error| match error {
                        agent_api::functionsweep::PullError::Unavailable(reason) => Err(reason),
                        agent_api::functionsweep::PullError::Failed(reason)
                        | agent_api::functionsweep::PullError::Mismatch(reason) => Ok(reason),
                    }),
                Ok(Err(FunctionFetchError::NotYet(reason))) => Err(Err(reason)),
                Ok(Err(FunctionFetchError::Refused(reason))) => Err(Ok(reason)),
                Ok(Err(FunctionFetchError::LeaseEnded)) => Err(Ok(
                    "the lease ended before its image layers arrived".to_string(),
                )),
                Err(_) => Err(Ok("the image layers fetch stopped".to_string())),
            };
            let Ok(mut state) = state.lock() else { return };
            state.running.remove(&lease_id);
            match outcome {
                Ok(reference) => {
                    state.waiting.remove(&lease_id);
                    state.ready.insert(lease_id, (digest, reference));
                }
                Err(Err(reason)) => {
                    let tries = state.waiting.get(&lease_id).map_or(0, |(_, tries)| *tries) + 1;
                    state.waiting.insert(
                        lease_id,
                        (std::time::Instant::now() + not_yet_wait(tries), tries),
                    );
                    tracing::info!(lease_id, %reason, "image layers not here yet; tried again");
                }
                Err(Ok(reason)) => {
                    state.waiting.remove(&lease_id);
                    state.refused.insert(lease_id, (digest, reason));
                    // A refused fetch leaves nothing behind to keep (IL7).
                    drop(state);
                    let ended = match records.write() {
                        Ok(mut guard) => guard.end_lease_number(lease_id, &mirror),
                        Err(_) => return,
                    };
                    let in_use = match records.read() {
                        Ok(guard) => guard.digests_in_use(),
                        Err(_) => return,
                    };
                    agent_core::layer_fetch::remove_unused_blobs(&blob_dir, &ended.blobs, &in_use);
                }
            }
        });
        Err("the image layers are being fetched, tried again".to_string())
    }

    async fn release(&self, lease_id: u64, deployed: bool) {
        if let Ok(mut state) = self.state.lock() {
            state.ready.remove(&lease_id);
        }
        if !deployed {
            self.end_layers(lease_id);
        }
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
