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
    /// `chain.allow_non_public_locators_dev`: lets a dev or E2E stack name a loopback storage node.
    allow_non_public: bool,
    /// `None` when this Agent has no delivery component (no encryption key): every deployment
    /// is then refused, with that reason.
    delivery: Option<Arc<SpecDelivery>>,
    verifier: Option<Arc<dyn agent_chain::ChainVerifier>>,
    /// The Agent's account; `None` when there is no chain, so every deployment is refused.
    provider: Option<[u8; 32]>,
    seed: [u8; 32],
    runtime: tokio::runtime::Handle,
    /// Leases whose part had a storage node left out (IL22): their missing objects get the clock
    /// of an unreachable node, since the node left out may hold them.
    left_out: std::sync::Mutex<std::collections::BTreeSet<agent_core::lease_layers::LeaseKey>>,
}

impl StorageLayerFactory {
    pub fn new(
        delivery: Option<Arc<SpecDelivery>>,
        verifier: Option<Arc<dyn agent_chain::ChainVerifier>>,
        provider: Option<[u8; 32]>,
        seed: [u8; 32],
        runtime: tokio::runtime::Handle,
        allow_non_public: bool,
    ) -> Self {
        Self {
            allow_non_public,
            delivery,
            verifier,
            provider,
            seed,
            runtime,
            left_out: Default::default(),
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
    async fn sources(&self, lease: u64) -> Result<(Vec<SourceRef>, bool), SourceError> {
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
        let (nodes, left_out) =
            usable_nodes(verifier.as_ref(), &part.nodes, self.allow_non_public, lease).await?;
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
        Ok((
            lease_image_sources(
                nodes,
                &identity,
                grant,
                &locators,
                IMAGE_READ_BUDGET,
                ReadTimeouts::default(),
                self.runtime.clone(),
            ),
            left_out > 0,
        ))
    }
}

impl LayerSourceFactory for StorageLayerFactory {
    fn sources_for(
        &self,
        tenant: TenantAccount,
        lease: u64,
    ) -> Result<Vec<SourceRef>, SourceError> {
        // The fetch runs on a blocking thread, and the part is read on the runtime. The scoped
        // thread is outside the runtime, so block_on there cannot nest.
        let (sources, left_out) = std::thread::scope(|scope| {
            scope
                .spawn(|| self.runtime.block_on(self.sources(lease)))
                .join()
                .map_err(|_| {
                    SourceError::Retry("the image-layers part lookup stopped".to_string())
                })?
        })?;
        // IL22: a lease with a storage node left out is remembered, so its missing objects get the
        // clock of an unreachable node (see `left_out`).
        if let Ok(mut set) = self.left_out.lock() {
            let key = agent_core::lease_layers::LeaseKey { tenant, lease };
            if left_out {
                set.insert(key);
            } else {
                set.remove(&key);
            }
        }
        Ok(sources)
    }

    fn left_out(&self, tenant: TenantAccount, lease: u64) -> bool {
        self.left_out
            .lock()
            .map(|set| set.contains(&agent_core::lease_layers::LeaseKey { tenant, lease }))
            .unwrap_or(false)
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

/// IL6 to IL12: an ordinary deploy's layers are fetched aside, through the same background
/// slots as the functions (`LeaseLayers::fetches`: 4 overall, 1 per tenant, a fair line). A fetch
/// that is not finished says try later at once, so the pull watcher is never held. A refusal for
/// good is kept per lease. A daemon that fails to pull is counted, as the functions count theirs.
pub struct OrdinaryImagePrepare {
    fetch: Arc<dyn agent_core::function_tie::FunctionImageFetch>,
    pull: Arc<agent_executor::function_target::DockerFunctionPull>,
    records: Arc<std::sync::RwLock<agent_core::lease_layers::LeaseLayers>>,
    mirror: String,
    blob_dir: std::path::PathBuf,
    /// Failed pulls per lease (IL12): the same limit the functions use.
    failed_pulls: Arc<std::sync::Mutex<std::collections::BTreeMap<u64, u32>>>,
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
            failed_pulls: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    /// Gives a lease's layers back: its references go pending, and blobs no live lease needs are
    /// deleted (the same as the executor's lease end, without a Docker call).
    fn end_layers(&self, lease_id: u64) {
        let ended = match self.records.write() {
            Ok(mut guard) => guard.end_lease_number(lease_id, &self.mirror),
            Err(_) => return,
        };
        self.delete_ended_blobs(&ended);
    }

    fn delete_ended_blobs(&self, ended: &agent_core::lease_layers::EndedLease) {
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
    ) -> Result<String, agent_chain::delivery::DeployRefusal> {
        use agent_core::lease_layers::{FetchAnswer, LeaseKey};
        let key = LeaseKey {
            tenant,
            lease: lease_id,
        };
        // A layer deploy is admitted only while Docker's disk can be read now: its room is checked
        // there, so an Agent that cannot read it refuses the deploy with the reason, and admits
        // again as soon as the disk answers. Workloads already running are not touched here.
        let answer = {
            let mut guard = self
                .records
                .write()
                .map_err(|_| "the image layers records are unavailable".to_string())?;
            if let Err(reason) = guard.docker_disk_answers() {
                return Err(agent_chain::delivery::DeployRefusal::Failed(format!(
                    "the image layers are refused: {reason}; this Agent takes no new deploy with layers until it can read Docker's disk, and a workload already running is not affected"
                )));
            }
            guard.fetches().ask(key, std::time::Instant::now())
        };
        match answer {
            FetchAnswer::Ready(reference) => Ok(reference),
            FetchAnswer::Refused(reason) => Err(agent_chain::delivery::DeployRefusal::Failed(
                format!("the image layers are refused: {reason}"),
            )),
            FetchAnswer::Retry => Err(agent_chain::delivery::DeployRefusal::Later(
                "the image layers are not here yet, tried again".to_string(),
            )),
            FetchAnswer::Start(flag) => {
                // IL6: the fetch and the pull run on their own task; this call returns at once.
                let fetch = Arc::clone(&self.fetch);
                let pull = Arc::clone(&self.pull);
                let records = Arc::clone(&self.records);
                let failed_pulls = Arc::clone(&self.failed_pulls);
                let digest = manifest_digest.to_string();
                let blob_dir = self.blob_dir.clone();
                let mirror = self.mirror.clone();
                tokio::spawn(async move {
                    tracing::info!(lease_id, digest = %digest, "image layers: fetch started");
                    let fetched = {
                        let flag = Arc::clone(&flag);
                        let digest = digest.clone();
                        tokio::task::spawn_blocking(move || {
                            fetch.fetch_for_function_cancellable(tenant, lease_id, &digest, &flag)
                        })
                        .await
                    };
                    let fetch_outcome = match &fetched {
                        Ok(Ok(_)) => "ok".to_string(),
                        Ok(Err(error)) => format!("{error:?}"),
                        Err(error) => format!("join: {error}"),
                    };
                    tracing::info!(lease_id, outcome = %fetch_outcome, "image layers: fetch returned");
                    let result = match fetched {
                        // IL34: the fetch's hold lives until this pull has ended, on every path.
                        Ok(Ok(_hold)) => match pull.pull_reference(tenant, lease_id, &digest).await
                        {
                            Ok(reference) => {
                                failed_pulls.lock().map(|mut m| m.remove(&lease_id)).ok();
                                Ok(reference)
                            }
                            // The daemon holds another image under this name: final.
                            Err(agent_api::functionsweep::PullError::Mismatch(reason)) => {
                                tracing::info!(lease_id, %reason, "image layers: the pull through the mirror failed");
                                Err(agent_core::function_tie::FunctionFetchError::Refused(
                                    reason,
                                ))
                            }
                            // The daemon or the mirror could not be reached: a try later, not counted.
                            Err(agent_api::functionsweep::PullError::Unavailable(reason)) => {
                                tracing::info!(lease_id, %reason, "image layers: the pull through the mirror failed");
                                Err(agent_core::function_tie::FunctionFetchError::NotYet(reason))
                            }
                            // The pull failed or timed out: counted, as the functions count theirs.
                            Err(agent_api::functionsweep::PullError::Failed(reason)) => {
                                tracing::info!(lease_id, %reason, "image layers: the pull through the mirror failed");
                                let tries = failed_pulls
                                    .lock()
                                    .map(|mut m| {
                                        let entry = m.entry(lease_id).or_insert(0);
                                        *entry += 1;
                                        *entry
                                    })
                                    .unwrap_or(1);
                                if tries >= agent_api::functionsweep::MAX_FAILED_PULLS {
                                    Err(agent_core::function_tie::FunctionFetchError::Refused(
                                        format!(
                                            "the image pull kept failing ({tries} tries): {reason}"
                                        ),
                                    ))
                                } else {
                                    Err(agent_core::function_tie::FunctionFetchError::NotYet(
                                        reason,
                                    ))
                                }
                            }
                        },
                        Ok(Err(error)) => Err(error),
                        Err(_) => Err(agent_core::function_tie::FunctionFetchError::NotYet(
                            "the image layers fetch stopped".to_string(),
                        )),
                    };
                    tracing::info!(
                        lease_id,
                        ok = result.is_ok(),
                        "image layers: fetch and pull settled"
                    );
                    let refused = match &result {
                        Err(agent_core::function_tie::FunctionFetchError::Refused(reason)) => {
                            Some(reason.clone())
                        }
                        _ => None,
                    };
                    if let Ok(mut guard) = records.write() {
                        guard.fetches().finish(key, &flag, result);
                    }
                    if let Some(reason) = refused {
                        // IL11: the refusal is kept, so a later head is refused without a download.
                        // Ending the lease alone would erase it, and the same image would download
                        // again at each head.
                        if let Ok(mut guard) = records.write() {
                            let ended = guard.refuse_for_good(key, reason, &mirror);
                            let in_use = guard.digests_in_use();
                            drop(guard);
                            agent_core::layer_fetch::remove_unused_blobs(
                                &blob_dir,
                                &ended.blobs,
                                &in_use,
                            );
                        }
                    }
                });
                Err(agent_chain::delivery::DeployRefusal::Later(
                    "the image layers are being fetched, tried again".to_string(),
                ))
            }
        }
    }

    async fn deploy_refused(
        &self,
        tenant: TenantAccount,
        lease_id: u64,
        final_reason: Option<String>,
    ) {
        // IL11: a try later keeps the prepared layers; only a refusal for good gives them back.
        let Some(reason) = final_reason else {
            return;
        };
        tracing::warn!(lease_id, %reason, "image layers: the deploy is refused for good");
        // IL11: the refusal is recorded after the lease's layers end, since the end erases it.
        let ended = match self.records.write() {
            Ok(mut guard) => guard.refuse_for_good(
                agent_core::lease_layers::LeaseKey {
                    tenant,
                    lease: lease_id,
                },
                reason,
                &self.mirror,
            ),
            Err(_) => return,
        };
        self.delete_ended_blobs(&ended);
    }

    async fn abandoned(&self, lease_id: u64) {
        self.abandoned_with(lease_id, None).await;
    }

    async fn bind(
        &self,
        tenant: TenantAccount,
        lease_id: u64,
        genesis: [u8; 32],
        commitment: [u8; 32],
    ) {
        let ended = match self.records.write() {
            Ok(mut guard) => guard.bind(
                agent_core::lease_layers::LeaseKey {
                    tenant,
                    lease: lease_id,
                },
                genesis,
                commitment,
                &self.mirror,
            ),
            Err(_) => return,
        };
        if let Some(ended) = ended {
            tracing::warn!(
                lease_id,
                "image layers: stored for another chain's lease; given back"
            );
            self.delete_ended_blobs(&ended);
        }
    }

    async fn kept_leases(&self) -> Vec<u64> {
        match self.records.read() {
            Ok(guard) => {
                let mut leases: Vec<u64> = guard.leases().iter().map(|key| key.lease).collect();
                leases.sort_unstable();
                leases.dedup();
                leases
            }
            Err(_) => Vec::new(),
        }
    }
}

impl OrdinaryImagePrepare {
    async fn abandoned_with(&self, lease_id: u64, refusal: Option<String>) {
        if let Ok(mut guard) = self.records.write() {
            guard.fetches().cancel_lease(lease_id);
        }
        if let Some(reason) = refusal {
            tracing::warn!(lease_id, %reason, "image layers: the deploy is refused for good");
        }
        self.end_layers(lease_id);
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

/// The most blob files one start removes (the start sweep): a bound, so a large directory is
/// cleared over several starts and never delays the start.
pub const START_SWEEP_LIMIT: usize = 4096;

/// Every `sha256:<64 lower hex>` in the bytes of a manifest. Conservative: any digest it names is
/// kept, even one that only looks like a reference.
fn digests_named_in(bytes: &[u8]) -> Vec<String> {
    const PREFIX: &[u8] = b"sha256:";
    let mut found = Vec::new();
    let mut i = 0;
    while i + PREFIX.len() + 64 <= bytes.len() {
        if &bytes[i..i + PREFIX.len()] == PREFIX {
            let hex = &bytes[i + PREFIX.len()..i + PREFIX.len() + 64];
            if hex
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            {
                found.push(format!("sha256:{}", String::from_utf8_lossy(hex)));
                i += PREFIX.len() + 64;
                continue;
            }
        }
        i += 1;
    }
    found
}

/// The blob files at start that no workload record's image needs. A record's image needs its
/// manifest and every digest the manifest names when it is a reference under the mirror. An image
/// that the mirror does not serve needs nothing here. `None` when a needed manifest cannot be read:
/// then nothing is removed, since what it names is unknown.
pub fn unused_blob_files(
    dir: &std::path::Path,
    image_refs: &[String],
    mirror: &str,
    limit: usize,
) -> Option<Vec<std::path::PathBuf>> {
    let prefix = format!("{mirror}/");
    let mut in_use: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for image in image_refs.iter().filter(|image| image.starts_with(&prefix)) {
        let (_, manifest) = image.rsplit_once('@')?;
        let hex = manifest.strip_prefix("sha256:")?;
        // A record whose manifest is gone was already given back at its end: it needs nothing.
        // Any other read error means what it names is unknown, so nothing is removed.
        let bytes = match std::fs::read(dir.join(hex)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        in_use.insert(manifest.to_string());
        in_use.extend(digests_named_in(&bytes));
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().to_string();
        let is_blob = name.len() == 64
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !is_blob || in_use.contains(&format!("sha256:{name}")) {
            continue;
        }
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        out.push(entry.path());
        if out.len() >= limit {
            break;
        }
    }
    Some(out)
}

/// Removes the unused blob files at start (see [`unused_blob_files`]). The image of every workload
/// record counts, whatever its phase and whichever chain it was made on, so a kept workload of
/// another chain keeps its layers. Returns how many files went.
pub fn sweep_unused_at_start(
    dir: &std::path::Path,
    state: &agent_core::local_state::LocalState,
    mirror: &str,
) -> usize {
    // Partial files left by a crash are never completed: remove them before any fetch, so they
    // stop counting in the stored bytes.
    let partials = remove_partial_files(dir);
    if partials > 0 {
        tracing::info!(
            partials,
            "image layers: partial layer files removed at start"
        );
    }
    let Ok(records) = state.workloads() else {
        tracing::warn!(
            "image layers: the start sweep is skipped, the workload records are unreadable"
        );
        return 0;
    };
    let images: Vec<String> = records.into_iter().map(|record| record.image).collect();
    let Some(files) = unused_blob_files(dir, &images, mirror, START_SWEEP_LIMIT) else {
        tracing::warn!("image layers: the start sweep is skipped, a needed manifest is unreadable");
        return 0;
    };
    let mut removed = 0;
    for file in files {
        if std::fs::remove_file(&file).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::info!(removed, "image layers: unused blob files removed at start");
    }
    removed
}

/// Removes every `.<hex>.<n>.partial` file in the layer directory. Returns how many went.
pub fn remove_partial_files(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let is_partial = name.starts_with('.') && name.ends_with(".partial");
        if is_partial
            && entry.file_type().is_ok_and(|t| t.is_file())
            && std::fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod start_sweep_tests {
    use super::*;

    #[test]
    fn a_record_whose_manifest_is_gone_needs_nothing_and_does_not_stop_the_sweep() {
        let dir = tempfile::tempdir().expect("tempdir");
        let unused = hex('c');
        std::fs::write(dir.path().join(&unused), b"unused").unwrap();
        // The record's manifest was given back at its end: it is missing, not unreadable.
        let images = vec![format!("127.0.0.1:5055/app@sha256:{}", hex('a'))];
        let files = unused_blob_files(dir.path(), &images, "127.0.0.1:5055", 10)
            .expect("a missing manifest is not an error");
        assert_eq!(files, vec![dir.path().join(&unused)]);
    }

    #[test]
    fn partial_files_are_removed_and_blobs_are_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let partial = format!(".{}.{:016x}.partial", hex('d'), 7u64);
        std::fs::write(dir.path().join(&partial), b"half").unwrap();
        std::fs::write(dir.path().join(hex('e')), b"whole").unwrap();
        assert_eq!(remove_partial_files(dir.path()), 1);
        assert!(!dir.path().join(&partial).exists());
        assert!(dir.path().join(hex('e')).exists());
    }

    fn hex(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    #[test]
    fn a_file_the_mirror_image_needs_is_kept_and_an_unused_one_is_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layer = hex('b');
        let unused = hex('c');
        let manifest = hex('a');
        // The manifest names the layer; the unused file is named by nothing.
        std::fs::write(
            dir.path().join(&manifest),
            format!("{{\"layers\":[{{\"digest\":\"sha256:{layer}\"}}]}}"),
        )
        .unwrap();
        std::fs::write(dir.path().join(&layer), b"layer").unwrap();
        std::fs::write(dir.path().join(&unused), b"unused").unwrap();
        let images = vec![format!("127.0.0.1:5055/app@sha256:{manifest}")];
        let files = unused_blob_files(dir.path(), &images, "127.0.0.1:5055", 10).expect("readable");
        assert_eq!(files, vec![dir.path().join(&unused)]);
    }

    #[test]
    fn an_unreadable_needed_manifest_removes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let unused = hex('c');
        std::fs::write(dir.path().join(&unused), b"unused").unwrap();
        // A manifest path that is a directory is a read error, not a missing manifest.
        std::fs::create_dir(dir.path().join(hex('a'))).unwrap();
        let images = vec![format!("127.0.0.1:5055/app@sha256:{}", hex('a'))];
        assert!(unused_blob_files(dir.path(), &images, "127.0.0.1:5055", 10).is_none());
    }

    #[test]
    fn the_sweep_is_bounded_per_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        for byte in ['c', 'd', 'e'] {
            std::fs::write(dir.path().join(hex(byte)), b"x").unwrap();
        }
        let files = unused_blob_files(dir.path(), &[], "127.0.0.1:5055", 2).expect("readable");
        assert_eq!(files.len(), 2);
    }
}

#[cfg(test)]
mod prepare_download_tests {
    use super::*;
    use agent_api::specdelivery::ImageLayersPrepare;
    use agent_core::function_tie::{FunctionFetchError, FunctionImageFetch};
    use agent_core::lease_layers::LeaseLayers;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counts every download and refuses it with a reason that cannot change.
    struct RefusingFetch {
        downloads: AtomicUsize,
    }

    impl FunctionImageFetch for RefusingFetch {
        fn fetch_for_function(
            &self,
            _tenant: TenantAccount,
            _lease: u64,
            _manifest_digest: &str,
        ) -> Result<agent_core::function_tie::PullHold, FunctionFetchError> {
            self.downloads.fetch_add(1, Ordering::SeqCst);
            Err(FunctionFetchError::Refused(
                "the manifest did not hash to its digest".to_string(),
            ))
        }
    }

    /// Asks `prepare` until the fetch has settled, and returns the answer it settles on.
    async fn settle(
        prepare: &OrdinaryImagePrepare,
        tenant: TenantAccount,
        lease: u64,
        digest: &str,
    ) -> String {
        for _ in 0..500 {
            match prepare.prepare(tenant, lease, digest).await {
                Err(refusal) if refusal.reason().contains("tried again") => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await
                }
                Err(refusal) => return refusal.reason().to_string(),
                Ok(reference) => panic!("a refused image was accepted: {reference}"),
            }
        }
        let last = prepare.prepare(tenant, lease, digest).await;
        panic!("the fetch never settled; the last answer was {last:?}")
    }

    #[tokio::test]
    async fn a_layer_deploy_is_refused_while_docker_disk_cannot_be_read_and_admitted_when_it_can() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fetch = Arc::new(RefusingFetch {
            downloads: AtomicUsize::new(0),
        });
        let docker = bollard::Docker::connect_with_local_defaults().expect("docker client");
        let records = Arc::new(std::sync::RwLock::new(LeaseLayers::new()));
        let pull = agent_executor::function_target::DockerFunctionPull::new(
            docker,
            Arc::clone(&records),
            "127.0.0.1:5055".to_string(),
        );
        let prepare = OrdinaryImagePrepare::new(
            fetch.clone(),
            pull,
            Arc::clone(&records),
            "127.0.0.1:5055".to_string(),
            dir.path().to_path_buf(),
        );
        let tenant = TenantAccount::from_committed_lease([2; 32]);
        let digest = format!("sha256:{}", "b".repeat(64));
        // Never read: the deploy is refused with the reason, and nothing is downloaded.
        let unknown = prepare.prepare(tenant, 11, &digest).await;
        assert!(
            matches!(
                &unknown,
                Err(agent_chain::delivery::DeployRefusal::Failed(reason)) if reason.contains("Docker's disk")
            ),
            "an unknown Docker disk must refuse, got {unknown:?}"
        );
        // Read at start: the deploy goes on to the fetch, which refuses the image itself.
        records
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), 0);
        let reason = settle(&prepare, tenant, 11, &digest).await;
        assert!(reason.contains("refused"), "{reason}");
        assert_eq!(fetch.downloads.load(Ordering::SeqCst), 1);
        // The disk stops answering after start: the next deploy is refused, and no download starts.
        let other = format!("sha256:{}", "c".repeat(64));
        records
            .write()
            .unwrap()
            .set_docker_root(dir.path().join("unplugged"), 0);
        let broken = prepare.prepare(tenant, 12, &other).await;
        assert!(
            matches!(
                &broken,
                Err(agent_chain::delivery::DeployRefusal::Failed(reason)) if reason.contains("cannot be read right now")
            ),
            "a disk that stopped answering must refuse, got {broken:?}"
        );
        assert_eq!(
            fetch.downloads.load(Ordering::SeqCst),
            1,
            "a refused deploy downloaded"
        );
        // It answers again: the next deploy is admitted again.
        records
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), 0);
        let back = settle(&prepare, tenant, 12, &other).await;
        assert!(back.contains("refused"), "{back}");
        assert_eq!(fetch.downloads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_refused_deploy_is_not_downloaded_again_at_a_later_head() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fetch = Arc::new(RefusingFetch {
            downloads: AtomicUsize::new(0),
        });
        let docker = bollard::Docker::connect_with_local_defaults().expect("docker client");
        let records = Arc::new(std::sync::RwLock::new(LeaseLayers::new()));
        let pull = agent_executor::function_target::DockerFunctionPull::new(
            docker,
            Arc::clone(&records),
            "127.0.0.1:5055".to_string(),
        );
        let prepare = OrdinaryImagePrepare::new(
            fetch.clone(),
            pull,
            Arc::clone(&records),
            "127.0.0.1:5055".to_string(),
            dir.path().to_path_buf(),
        );
        let tenant = TenantAccount::from_committed_lease([1; 32]);
        let digest = format!("sha256:{}", "a".repeat(64));
        // The Docker disk is read at start, as the Agent does before any layer deploy.
        records
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), 0);
        let first = settle(&prepare, tenant, 9, &digest).await;
        assert!(first.contains("refused"), "{first}");
        prepare.deploy_refused(tenant, 9, Some(first.clone())).await;
        let later = prepare.prepare(tenant, 9, &digest).await;
        assert!(
            matches!(
                &later,
                Err(agent_chain::delivery::DeployRefusal::Failed(reason)) if reason.contains("refused")
            ),
            "a later head must see the refusal, got {later:?}"
        );
        assert_eq!(
            fetch.downloads.load(Ordering::SeqCst),
            1,
            "the same refused image was downloaded again"
        );
    }
}

/// IL20: the nodes of a part that can be used now. A node that cannot be used is left out and
/// logged; when none is left the part waits, since a node may come back. Never final here.
pub fn keep_usable<T>(
    lease: u64,
    nodes: Vec<(String, Result<T, String>)>,
) -> Result<Vec<T>, SourceError> {
    let mut kept = Vec::with_capacity(nodes.len());
    for (address, outcome) in nodes {
        match outcome {
            Ok(target) => kept.push(target),
            Err(reason) => {
                tracing::warn!(lease, node = %address, %reason, "image layers: a storage node of the part is left out");
            }
        }
    }
    if kept.is_empty() {
        return Err(SourceError::Retry(
            "no storage node of the part can be used yet; the part waits".to_string(),
        ));
    }
    Ok(kept)
}

/// IL20: the nodes of a part that can be used now, with their keys read at the finalized head, and
/// how many were left out. A node is left out when its address is not public or it is not an
/// active provider in the finalized registry. A chain read that fails is a retry for the whole part.
pub async fn usable_nodes(
    verifier: &dyn agent_chain::ChainVerifier,
    nodes: &[agent_chain::image_layers_part::NodeEntry],
    allow_non_public: bool,
    lease: u64,
) -> Result<(Vec<NodeTarget>, usize), SourceError> {
    let mut collected: Vec<(String, Result<NodeTarget, String>)> = Vec::with_capacity(nodes.len());
    for node in nodes {
        let address = match agent_chain::storage_node_key::check_node_address_with(
            &node.address,
            allow_non_public,
        ) {
            Ok(address) => address,
            Err(reason) => {
                collected.push((node.address.clone(), Err(reason)));
                continue;
            }
        };
        let public_key =
            match agent_chain::storage_node_key::storage_node_key(verifier, &node.account).await {
                Ok(key) => key,
                Err(agent_chain::storage_node_key::NodeKeyError::Chain) => {
                    return Err(SourceError::Retry(
                        "the storage node's key could not be read yet".to_string(),
                    ))
                }
                Err(_) => {
                    collected.push((
                        node.address.clone(),
                        Err("it is not an active provider in the finalized registry".to_string()),
                    ));
                    continue;
                }
            };
        collected.push((
            node.address.clone(),
            Ok(NodeTarget {
                address: address.to_string(),
                public_key,
            }),
        ));
    }
    let left_out = collected
        .iter()
        .filter(|(_, outcome)| outcome.is_err())
        .count();
    Ok((keep_usable(lease, collected)?, left_out))
}

#[cfg(test)]
mod usable_node_tests {
    use super::*;

    use agent_chain::image_layers_part::NodeEntry;
    use agent_chain::verifier::ExpectedRuntimeVersion;
    use agent_chain::{ChainError, ChainVerifier, FinalizedHead, LagStatus, RuntimeVersionInfo};
    use std::collections::HashMap;
    use std::time::Duration;

    /// A chain that answers the provider registry from a map, or fails every read.
    struct Registry {
        records: HashMap<Vec<u8>, Vec<u8>>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl ChainVerifier for Registry {
        fn source_name(&self) -> &'static str {
            "usable-node-test"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            unimplemented!("not read by these tests")
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            unimplemented!("not read by these tests")
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            unimplemented!("not read by these tests")
        }
        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            if self.fail {
                return Err(ChainError::NotSynced("test: reads disabled".into()));
            }
            Ok(self.records.get(key).cloned())
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!("not read by these tests")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            unimplemented!("not read by these tests")
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!("not read by these tests")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!("not read by these tests")
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            unimplemented!("not read by these tests")
        }
        fn max_finality_lag(&self) -> u64 {
            unimplemented!("not read by these tests")
        }
        fn max_finality_stale(&self) -> Duration {
            unimplemented!("not read by these tests")
        }
    }

    /// A provider record as the registry stores it: the key at 32..64, the status at 64. Status 0
    /// is active; 4 is removed.
    fn record(key: u8, status: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; 65];
        bytes[32..64].fill(key);
        bytes[64] = status;
        bytes
    }

    fn registry_of(entries: &[(u8, u8, u8)], fail: bool) -> Registry {
        // (account byte, key byte, status)
        let records = entries
            .iter()
            .map(|(account, key, status)| {
                (
                    agent_chain::bond::providers_storage_key(&[*account; 32]),
                    record(*key, *status),
                )
            })
            .collect();
        Registry { records, fail }
    }

    fn node(account: u8, address: &str) -> NodeEntry {
        NodeEntry {
            account: [account; 32],
            address: address.to_string(),
        }
    }

    #[tokio::test]
    async fn a_removed_node_and_a_non_public_one_are_left_out_and_the_good_one_serves_with_its_key()
    {
        let chain = registry_of(&[(1, 0x11, 4), (2, 0x22, 0), (3, 0x33, 0)], false);
        let nodes = vec![
            node(1, "1.1.1.1:9000"),
            node(2, "8.8.8.8:9000"),
            node(3, "10.0.0.1:9000"),
        ];
        let (kept, left_out) = usable_nodes(&chain, &nodes, false, 7)
            .await
            .expect("one usable node serves");
        assert_eq!(left_out, 2);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].address, "8.8.8.8:9000");
        assert_eq!(kept[0].public_key, [0x22; 32], "the good node's own key");
    }

    #[tokio::test]
    async fn a_function_whose_only_node_is_removed_waits() {
        let chain = registry_of(&[(1, 0x11, 4)], false);
        let nodes = vec![node(1, "1.1.1.1:9000")];
        let result = usable_nodes(&chain, &nodes, false, 7).await;
        assert!(matches!(result, Err(SourceError::Retry(_))), "{result:?}");
    }

    #[tokio::test]
    async fn a_failing_chain_read_is_a_retry_for_the_part() {
        let chain = registry_of(&[(2, 0x22, 0)], true);
        let nodes = vec![node(2, "8.8.8.8:9000")];
        let result = usable_nodes(&chain, &nodes, false, 7).await;
        assert!(matches!(result, Err(SourceError::Retry(_))), "{result:?}");
    }

    #[test]
    fn a_part_with_one_node_gone_is_served_by_the_others() {
        let kept = keep_usable(
            7,
            vec![
                ("10.0.0.1:9000".to_string(), Err("removed".to_string())),
                ("203.0.113.5:9000".to_string(), Ok(5u8)),
            ],
        )
        .expect("one usable node serves");
        assert_eq!(kept, vec![5]);
    }

    #[test]
    fn a_function_whose_only_node_is_gone_waits() {
        let result = keep_usable::<u8>(
            7,
            vec![("10.0.0.1:9000".to_string(), Err("removed".to_string()))],
        );
        assert!(matches!(result, Err(SourceError::Retry(_))), "{result:?}");
    }
}
