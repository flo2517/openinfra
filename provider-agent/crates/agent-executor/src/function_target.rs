//! Docker target for reserved-lease functions (ADR-061 Stage 1).
//!
//! Each invocation runs a fresh container from the function's image reference
//! with no network and the function's memory cap. The container is removed when
//! the invocation ends, including when the service drops the future at its
//! timeout (the removal runs in a guard's `Drop`). Input travels hex-encoded in
//! the `OI_INVOKE_BODY` variable, and the output is the container's stdout.

use std::collections::HashMap;
use std::fmt::Write as _;

use std::sync::{Arc, RwLock};

use agent_core::invocation_service::InvocationTarget;
use agent_core::lease_layers::{Digest, LeaseKey, LeaseLayers};
use bollard::container::{
    Config, CreateContainerOptions, LogOutput, LogsOptions, RemoveContainerOptions,
};
use bollard::models::HostConfig;
use bollard::Docker;
use futures_util::StreamExt;

use crate::{BollardEngine, ContainerEngine, Writes};

/// One CPU, in Docker's nano units.
pub const FUNCTION_NANO_CPUS: i64 = 1_000_000_000;
/// Processes and threads a function may have at once.
pub const FUNCTION_PIDS_LIMIT: i64 = 64;

/// Largest input accepted, in bytes (before hex encoding).
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Largest output kept, in bytes; a longer output is cut and marked.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Connects to the local Docker daemon, as the executor does.
pub fn connect() -> Result<Docker, bollard::errors::Error> {
    Docker::connect_with_local_defaults()
}

pub struct DockerFunctionTarget {
    docker: Docker,
    image: String,
    memory_bytes: i64,
    tie: Option<FunctionTie>,
}

/// The image-to-tenant tie (ADR-077 I2): the lease whose own fetched copy must hold the
/// function's image. Another tenant's copy, or a copy Docker already holds, never counts.
#[derive(Clone)]
pub struct FunctionTie {
    pub layers: Arc<RwLock<LeaseLayers>>,
    pub key: LeaseKey,
    /// The mirror address this lease's copy is served from (FI2): the container starts from
    /// the reference it serves, never from the spec's own name.
    pub mirror: String,
}

/// The refusal when no grant serves the image. It names the rule and nothing about other tenants.
pub const TIE_REFUSED: &str =
    "the function image is not held for this lease (ADR-077): refused until the tenant's image is fetched for it";
/// The refusal for a function with no tenant to tie to: a static config entry, a function
/// registered after a restart before its tenant is read again, or the image layers mirror off.
pub const TIE_UNTIED: &str =
    "this function has no tenant to tie its image to (static config, restart, or the image layers mirror is off): refused (ADR-077)";

impl DockerFunctionTarget {
    /// `image` must be a digest-pinned reference in production (ADR-066 §3).
    pub fn new(docker: Docker, image: impl Into<String>, memory_mb: u32) -> Self {
        Self {
            docker,
            image: image.into(),
            memory_bytes: i64::from(memory_mb) * 1024 * 1024,
            tie: None,
        }
    }

    /// Binds the function to its lease's tenant copy (ADR-077 I2). Without a tie every call is refused.
    pub fn with_tie(mut self, tie: FunctionTie) -> Self {
        self.tie = Some(tie);
        self
    }

    /// Refuses unless this lease's own fetched copy holds the function's digest. Runs before any
    /// container is created, so a refused call starts nothing.
    pub fn check_tie(&self) -> Result<(), String> {
        self.serving_image().map(|_| ())
    }

    /// The reference a container starts from: this lease's own copy's mirror reference for the
    /// digest (FI2). Refused when that copy does not serve it, so no other tenant's copy counts.
    pub fn serving_image(&self) -> Result<String, String> {
        let Some(tie) = &self.tie else {
            return Err(TIE_UNTIED.to_string());
        };
        let digest = self
            .image
            .rsplit_once('@')
            .and_then(|(_, digest)| Digest::parse(digest).ok())
            .ok_or_else(|| TIE_REFUSED.to_string())?;
        tie.layers
            .read()
            .ok()
            .and_then(|layers| layers.serving_reference(tie.key, &digest, &tie.mirror))
            .ok_or_else(|| TIE_REFUSED.to_string())
    }

    /// The sandbox of one invocation: no network (ADR-061 §8; stricter than the
    /// ADR-073 bridge policy, so no exception is needed), a read-only root with a
    /// small noexec /tmp, every capability dropped, no privilege gain, no swap,
    /// one CPU, and a process cap.
    pub fn host_config(&self) -> HostConfig {
        HostConfig {
            memory: Some(self.memory_bytes),
            memory_swap: Some(self.memory_bytes),
            nano_cpus: Some(FUNCTION_NANO_CPUS),
            pids_limit: Some(FUNCTION_PIDS_LIMIT),
            network_mode: Some("none".to_string()),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            tmpfs: Some(HashMap::from([(
                "/tmp".to_string(),
                "rw,noexec,nosuid,size=64m".to_string(),
            )])),
            // FT1: the container's log file is bounded, so one call cannot fill the disk.
            log_config: Some(bollard::models::HostConfigLogConfig {
                typ: Some("json-file".to_string()),
                config: Some(HashMap::from([
                    ("max-size".to_string(), "1m".to_string()),
                    ("max-file".to_string(), "1".to_string()),
                ])),
            }),
            ..Default::default()
        }
    }
}

/// Removes its container when dropped, so a timeout or an error never leaves one behind.
struct Cleanup {
    docker: Docker,
    id: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let docker = self.docker.clone();
        let id = std::mem::take(&mut self.id);
        // Drop runs inside the runtime that polled the future; a removal that
        // cannot be spawned (no runtime) is logged, not silently skipped.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    let _ = docker
                        .remove_container(
                            &id,
                            Some(RemoveContainerOptions {
                                force: true,
                                ..Default::default()
                            }),
                        )
                        .await;
                });
            }
            Err(_) => tracing::error!(container = %id, "no runtime to remove a function container"),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

#[async_trait::async_trait]
impl InvocationTarget for DockerFunctionTarget {
    async fn run(&self, lease_id: u64, body: &[u8]) -> Result<Vec<u8>, String> {
        let image = self.serving_image()?;
        if body.len() > MAX_INPUT_BYTES {
            return Err("input is larger than the function accepts".to_string());
        }
        let name = format!("oi-fn-{lease_id}-{}", hex(&rand_suffix()));
        let config = Config {
            image: Some(image),
            env: Some(vec![format!("OI_INVOKE_BODY={}", hex(body))]),
            network_disabled: Some(true),
            host_config: Some(self.host_config()),
            ..Default::default()
        };
        // ADR-079: the same checks as a workload, at create and at start.
        // The creation runs in a task of its own, and its result IS the guard: if this call is
        // cancelled or times out while the engine is still creating, nobody waits for the result,
        // and the guard that comes out of the task removes whatever the engine made.
        let docker = self.docker.clone();
        let task_name = name.clone();
        let create = tokio::spawn(async move {
            let engine = BollardEngine::over(docker.clone());
            let id = engine
                .create_checked(
                    CreateContainerOptions {
                        name: task_name,
                        platform: None,
                    },
                    config,
                    Writes::Nothing,
                )
                .await
                .map_err(|e| format!("create: {e}"))?
                .map_err(|e| format!("create: {e}"))?;
            Ok::<Cleanup, String>(Cleanup { docker, id })
        });
        let cleanup = create
            .await
            .map_err(|error| format!("create: the creation ended abnormally: {error}"))??;
        // From here the guard removes the container however this ends.
        let id = cleanup.id.clone();
        let engine = BollardEngine::over(self.docker.clone());
        engine
            .start(&id, agent_core::gate::StartMounts::NoVolumes)
            .await
            .map_err(|e| format!("start: {e}"))?;
        // Every call creates and starts its own container (above) and removes it after
        // (the guard). So each call is a cold start: this build has no warm start, because
        // no container is reused between calls.
        tracing::info!(lease_id, container = %name, start = "cold", "function container started");
        let mut waits = self.docker.wait_container::<String>(&id, None);
        let status = waits
            .next()
            .await
            .ok_or_else(|| "the container ended without a status".to_string())?
            .map_err(|e| format!("wait: {e}"))?;
        if status.status_code != 0 {
            return Err(format!(
                "the function exited with status {}",
                status.status_code
            ));
        }
        let mut output = Vec::new();
        let mut logs = self.docker.logs::<String>(
            &id,
            Some(LogsOptions {
                stdout: true,
                ..Default::default()
            }),
        );
        while let Some(chunk) = logs.next().await {
            if let LogOutput::StdOut { message } = chunk.map_err(|e| format!("logs: {e}"))? {
                output.extend_from_slice(&message);
                if output.len() > MAX_OUTPUT_BYTES {
                    output.truncate(MAX_OUTPUT_BYTES);
                    break;
                }
            }
        }
        Ok(output)
    }
}

/// A random 8-byte suffix so two invocations of one function never share a name.
fn rand_suffix() -> [u8; 8] {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    hasher.finish().to_be_bytes()
}

/// One pull attempt for a function image is bounded like a workload's (ADR-052 Stage 0).
pub const FUNCTION_PULL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// Pulls a fetched function's serving reference into the Docker daemon and checks it (FN7).
/// A pull that fails or times out is `Failed`, and the pass retries it. A daemon image that is
/// not the declared digest is `Mismatch`, which is final.
pub struct DockerFunctionPull {
    docker: Docker,
    layers: Arc<RwLock<LeaseLayers>>,
    mirror: String,
    /// The reference pulled for each lease, so it can be removed once the lease is gone (FN11b).
    pulled: std::sync::Mutex<std::collections::BTreeMap<u64, String>>,
}

impl DockerFunctionPull {
    pub fn new(docker: Docker, layers: Arc<RwLock<LeaseLayers>>, mirror: String) -> Self {
        Self {
            docker,
            layers,
            mirror,
            pulled: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    /// Pulls and checks the lease's serving reference, and returns it. Its errors are not yet
    /// classified: `pull` does that.
    /// Pulls the digest's reference from this lease's copy through the mirror, and returns it.
    /// Used by the function path and by an ordinary deploy with image layers (ADR-077).
    pub async fn pull_reference(
        &self,
        tenant: agent_core::TenantAccount,
        lease_id: u64,
        digest: &str,
    ) -> Result<String, agent_api::functionsweep::PullError> {
        use agent_api::functionsweep::PullError;
        let parsed = parse_declared_digest(digest)?;
        let key = LeaseKey {
            tenant,
            lease: lease_id,
        };
        let reference = self
            .layers
            .read()
            .ok()
            .and_then(|layers| layers.serving_reference(key, &parsed, &self.mirror))
            .ok_or_else(|| {
                PullError::Failed("this lease's copy does not serve the digest".to_string())
            })?;
        let options = bollard::image::CreateImageOptions {
            from_image: reference.clone(),
            ..Default::default()
        };
        let mut stream = self.docker.create_image(Some(options), None, None);
        let pulled = tokio::time::timeout(FUNCTION_PULL_TIMEOUT, async {
            while let Some(event) = stream.next().await {
                event.map_err(|error| {
                    format!("pulling {reference}: {}", pull_error_detail(&error))
                })?;
            }
            Ok::<(), String>(())
        })
        .await;
        match pulled {
            Err(_) => {
                return Err(PullError::Failed(format!(
                    "timed out after {FUNCTION_PULL_TIMEOUT:?} pulling the function image"
                )))
            }
            Ok(Err(reason)) => return Err(PullError::Failed(reason)),
            Ok(Ok(())) => {}
        }
        let inspected = self
            .docker
            .inspect_image(&reference)
            .await
            .map_err(|error| PullError::Failed(format!("inspecting the pulled image: {error}")))?;
        let digests = inspected.repo_digests.unwrap_or_default();
        if daemon_holds_reference(&digests, &reference) {
            Ok(reference)
        } else {
            Err(PullError::Mismatch(format!(
                "the daemon holds {digests:?}, not {digest}"
            )))
        }
    }
}

#[async_trait::async_trait]
impl agent_api::functionsweep::FunctionImagePull for DockerFunctionPull {
    async fn pull(
        &self,
        tenant: agent_core::TenantAccount,
        lease_id: u64,
        digest: &str,
    ) -> Result<(), agent_api::functionsweep::PullError> {
        use agent_api::functionsweep::PullError;
        match self.pull_reference(tenant, lease_id, digest).await {
            Ok(reference) => {
                if let Ok(mut pulled) = self.pulled.lock() {
                    pulled.insert(lease_id, reference);
                }
                Ok(())
            }
            // FN16: a daemon that cannot be reached is an outage, not an answer about the image.
            Err(PullError::Failed(reason)) if self.docker.ping().await.is_err() => {
                Err(PullError::Unavailable(reason))
            }
            Err(error) => Err(error),
        }
    }

    fn held(&self) -> Vec<u64> {
        self.pulled
            .lock()
            .map(|pulled| pulled.keys().copied().collect())
            .unwrap_or_default()
    }

    /// FN11b: removes the reference this lease pulled. Docker refuses while a container still uses it,
    /// and that error is left alone: the image goes once nothing uses it.
    async fn forget(&self, lease_id: u64) {
        let reference = self
            .pulled
            .lock()
            .ok()
            .and_then(|mut pulled| pulled.remove(&lease_id));
        if let Some(reference) = reference {
            let _ = self.docker.remove_image(&reference, None, None).await;
        }
    }
}

/// Live checks against a Docker daemon. They need the local test image
/// `openinfra-function-test:local` (a static binary that echoes, or sleeps
/// when its input starts with "sleep"). Run with `cargo test -- --ignored`.
/// Registers a verified function spec's function on the invocation service:
/// the Docker target for its digest-pinned image, with the function's own
/// duration cap and the lease's end (ADR-045 Amendment 5, ADR-061 Stage 1).
pub struct DockerFunctionRegistry {
    docker: Docker,
    service: std::sync::Arc<agent_core::invocation_service::InvocationService>,
    /// The lease layer records (ADR-077) and the mirror address they are served from. `None`
    /// while the image layers mirror is off: then no function can be tied, and every call is refused.
    layers: Option<(Arc<RwLock<LeaseLayers>>, String)>,
}

impl DockerFunctionRegistry {
    pub fn new(
        docker: Docker,
        service: std::sync::Arc<agent_core::invocation_service::InvocationService>,
        layers: Option<(Arc<RwLock<LeaseLayers>>, String)>,
    ) -> Self {
        Self {
            docker,
            service,
            layers,
        }
    }
}

impl agent_core::invocation_service::FunctionRegistry for DockerFunctionRegistry {
    fn register(
        &self,
        lease_id: u64,
        declaration: &agent_core::invocation_service::FunctionDeclaration,
        lease_end_unix: u64,
    ) -> Result<(), String> {
        let mut target = DockerFunctionTarget::new(
            self.docker.clone(),
            declaration.image_digest.clone(),
            declaration.memory_mb,
        );
        // ADR-077 I2: the tie is this lease's own key, from the finalized lease's tenant.
        if let (Some((layers, mirror)), Some(tenant)) = (&self.layers, declaration.tenant) {
            target = target.with_tie(FunctionTie {
                layers: layers.clone(),
                mirror: mirror.clone(),
                key: LeaseKey {
                    tenant,
                    lease: lease_id,
                },
            });
        }
        let function = agent_core::invocation_service::ReservedFunction::new(
            lease_id,
            declaration.memory_mb,
            std::sync::Arc::new(target),
        )
        .map_err(|error| error.to_string())?
        .with_bounds(declaration.max_duration_ms, Some(lease_end_unix));
        self.service.register(function);
        Ok(())
    }

    fn mark_live(&self, lease_id: u64, now_unix: u64) {
        self.service.mark_live(lease_id, now_unix);
    }
}

/// FN17: whether the daemon holds exactly the reference this Agent pulled: this mirror's address, this
/// lease's own name and the digest. A digest alone would also match a copy under another repository name.
fn daemon_holds_reference(repo_digests: &[String], reference: &str) -> bool {
    repo_digests.iter().any(|entry| entry == reference)
}

/// The digest a function declares, as `Digest` reads it. A declaration carries the reference
/// (`name@sha256:<hex>`, as tenantctl sends it), and the digest is the part after the `@`, the
/// same form the layer fetch reads (`manifest_digest_of`).
fn parse_declared_digest(declared: &str) -> Result<Digest, agent_api::functionsweep::PullError> {
    Digest::parse(agent_core::layer_fetch::manifest_digest_of(declared)).map_err(|error| {
        agent_api::functionsweep::PullError::Mismatch(format!(
            "the declared digest is not valid: {error:?}"
        ))
    })
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use agent_core::invocation_service::{InvocationService, InvokeError, ReservedFunction};
    use agent_core::layer_fetch::{fetch_lease_image, ImageLimits, LayerSource};
    use agent_core::lease_layers::{LeaseKey, LeaseLayers};
    use agent_core::TenantAccount;
    use std::io::Read;
    use std::sync::{Arc, RwLock};

    /// The test image: `openinfra-function-test` pushed to a loopback registry, so Docker
    /// resolves this digest reference. Its folder is named by `OI_FN_FIXTURE`; see the
    /// fixture notes in the PR that added this module.
    const DIGEST: &str = "sha256:6ec19fc2ba3db4665d1fb1ff5681df3a95bbe8c48b3c786f8ea2c8482e061658";
    const REFERENCE: &str =
        "127.0.0.1:5000/fn-test@sha256:6ec19fc2ba3db4665d1fb1ff5681df3a95bbe8c48b3c786f8ea2c8482e061658";
    const TENANT: [u8; 32] = [9; 32];

    /// Serves the fixture's blobs by digest, the way the registry would.
    struct Fixture(std::path::PathBuf);

    impl LayerSource for Fixture {
        fn open(&self, digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            let path = self.0.join("blobs").join(digest.replace(':', "_"));
            match std::fs::File::open(path) {
                Ok(file) => Ok(Some(Box::new(file) as Box<dyn Read + Send>)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            }
        }
    }

    fn fixture_dir() -> std::path::PathBuf {
        std::env::var_os("OI_FN_FIXTURE")
            .map(std::path::PathBuf::from)
            .expect("OI_FN_FIXTURE must name the fixture folder")
    }

    fn lease_key(lease: u64) -> LeaseKey {
        LeaseKey {
            tenant: TenantAccount::from_committed_lease(TENANT),
            lease,
        }
    }

    /// The lease's own copy, fetched and accepted through the real path (ADR-077).
    fn fetched_layers(lease: u64) -> (Arc<RwLock<LeaseLayers>>, tempfile::TempDir) {
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let source = Fixture(fixture_dir());
        let work = tempfile::tempdir().expect("work folder");
        fetch_lease_image(
            lease_key(lease),
            DIGEST,
            &[Arc::new(source) as agent_core::layer_fetch::SourceRef],
            work.path(),
            ImageLimits::default(),
            &layers,
            true,
        )
        .expect("the fixture image fetches and is accepted for this lease");
        (layers, work)
    }

    fn tied_service(
        layers: Arc<RwLock<LeaseLayers>>,
        lease: u64,
        memory_mb: u32,
    ) -> InvocationService {
        let docker = Docker::connect_with_local_defaults().unwrap();
        let target =
            DockerFunctionTarget::new(docker, REFERENCE, memory_mb).with_tie(FunctionTie {
                layers,
                key: lease_key(lease),
                mirror: "127.0.0.1:5055".to_string(),
            });
        InvocationService::new(vec![ReservedFunction::new(
            lease,
            memory_mb,
            Arc::new(target),
        )
        .unwrap()])
    }

    /// The guard removes a container in a spawned task after the call returns, so a test
    /// waits for it (up to ten seconds) instead of racing it.
    async fn removed(docker: &Docker, lease: u64) -> bool {
        for _ in 0..100 {
            if containers_for(docker, lease).await == 0 {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// A finalized read showed the lease live; invoke needs that mark.
    fn live(svc: &InvocationService, lease: u64) {
        assert!(
            svc.mark_live(lease, now_unix()),
            "the function is registered"
        );
    }

    async fn containers_for(docker: &Docker, lease: u64) -> usize {
        let mut filters: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        filters.insert("name".to_string(), vec![format!("oi-fn-{lease}-")]);
        docker
            .list_containers(Some(bollard::container::ListContainersOptions::<String> {
                all: true,
                filters,
                ..Default::default()
            }))
            .await
            .unwrap()
            .len()
    }

    /// FN7 piece 2 on the real daemon: the lease's copy, fetched through the real path, is served
    /// over loopback by the mirror (FolderBlobStore), and DockerFunctionPull pulls the serving
    /// reference into the daemon and checks the digest. Needs a Docker daemon and OI_FN_FIXTURE,
    /// the serverless fixture folder (blobs/ named by bare digest).
    #[tokio::test]
    #[ignore = "needs a Docker daemon and OI_FN_FIXTURE (the serverless fixture folder)"]
    async fn the_serving_reference_pulls_and_its_digest_is_checked() {
        use agent_api::functionsweep::{FunctionImagePull, PullError};
        use agent_core::layer_blob_store::FolderBlobStore;
        use agent_core::lease_mirror::BlobStore;
        const FIXTURE_DIGEST: &str =
            "sha256:76a72d5cd34dd8bf25fee8099ab48c1cff83d0fc47dd32515265b3e5ceb2c2d1";
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let work = tempfile::tempdir().expect("work folder");
        fetch_lease_image(
            lease_key(70),
            FIXTURE_DIGEST,
            &[Arc::new(Fixture(fixture_dir())) as agent_core::layer_fetch::SourceRef],
            work.path(),
            ImageLimits::default(),
            &layers,
            true,
        )
        .expect("the fixture image fetches and is accepted for this lease");
        let blobs: Arc<dyn BlobStore> =
            Arc::new(FolderBlobStore::new(work.path()).expect("the blob folder"));
        let listener = agent_core::lease_mirror::listener_config(true, "127.0.0.1:0")
            .expect("a loopback listener");
        let (address, _serving) = agent_core::lease_mirror::serve(
            layers.clone(),
            blobs,
            listener,
            Some(Arc::new(|_, _| agent_core::layer_fetch::LiveRead::Live)),
        )
        .await
        .expect("the mirror serves");
        let docker = Docker::connect_with_local_defaults().expect("a Docker client");
        let pull = DockerFunctionPull::new(docker, layers.clone(), address.to_string());
        let tenant = lease_key(70).tenant;
        pull.pull(tenant, 70, FIXTURE_DIGEST)
            .await
            .expect("the pulled image checks out against its digest");
        // A digest this lease's copy does not serve is never pulled: the pass retries, it does not pull.
        let unserved = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        assert!(matches!(
            pull.pull(tenant, 70, unserved).await,
            Err(PullError::Failed(_))
        ));
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon, the loopback registry and OI_FN_FIXTURE"]
    async fn a_tied_function_runs_in_the_sandbox_and_its_container_is_removed() {
        let (layers, _work) = fetched_layers(60);
        let svc = tied_service(layers, 60, 128);
        live(&svc, 60);
        let out = svc
            .invoke(TENANT, 60, [11; 16], b"hi", 20_000)
            .await
            .unwrap();
        // net=closed: no outbound dial. ro=yes: the root refuses writes. tmp=noexec: a copy of
        // the binary in /tmp cannot run.
        assert_eq!(out, b"ok:hi|net=closed|ro=yes|tmp=noexec");
        let docker = Docker::connect_with_local_defaults().unwrap();
        assert!(removed(&docker, 60).await, "the container is removed");
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon, the loopback registry and OI_FN_FIXTURE"]
    async fn a_tied_function_has_no_capabilities_and_no_new_privileges() {
        let (layers, _work) = fetched_layers(61);
        let svc = tied_service(layers, 61, 128);
        live(&svc, 61);
        let out = svc
            .invoke(TENANT, 61, [13; 16], b"proc", 20_000)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("CapEff:\t0000000000000000"), "{text}");
        assert!(text.contains("NoNewPrivs:\t1"), "{text}");
        let docker = Docker::connect_with_local_defaults().unwrap();
        assert!(removed(&docker, 61).await, "the container is removed");
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon, the loopback registry and OI_FN_FIXTURE"]
    async fn a_tied_function_past_its_memory_cap_is_killed() {
        let (layers, _work) = fetched_layers(62);
        let svc = tied_service(layers, 62, 128);
        live(&svc, 62);
        let res = svc.invoke(TENANT, 62, [14; 16], b"alloc", 20_000).await;
        assert!(matches!(res, Err(InvokeError::TargetFailed(_))), "{res:?}");
        let docker = Docker::connect_with_local_defaults().unwrap();
        assert!(
            removed(&docker, 62).await,
            "the killed container is removed"
        );
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon, the loopback registry and OI_FN_FIXTURE"]
    async fn a_tied_function_past_its_time_limit_is_stopped_and_its_container_removed() {
        let (layers, _work) = fetched_layers(63);
        let svc = tied_service(layers, 63, 128);
        live(&svc, 63);
        let started = std::time::Instant::now();
        let res = svc.invoke(TENANT, 63, [2; 16], b"sleep", 2_000).await;
        assert_eq!(res, Err(InvokeError::Timeout));
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
        let docker = Docker::connect_with_local_defaults().unwrap();
        assert!(
            removed(&docker, 63).await,
            "a timed-out function left its container behind"
        );
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon, the loopback registry and OI_FN_FIXTURE"]
    async fn an_untied_function_is_refused_before_any_container_starts() {
        let docker = Docker::connect_with_local_defaults().unwrap();
        let target = DockerFunctionTarget::new(docker.clone(), REFERENCE, 128);
        let svc = InvocationService::new(vec![
            ReservedFunction::new(64, 128, Arc::new(target)).unwrap()
        ]);
        live(&svc, 64);
        let res = svc.invoke(TENANT, 64, [15; 16], b"hi", 20_000).await;
        match res {
            Err(InvokeError::TargetFailed(message)) => {
                assert_eq!(message, TIE_UNTIED);
            }
            other => panic!("an untied function must be refused, got {other:?}"),
        }
        assert_eq!(
            containers_for(&docker, 64).await,
            0,
            "no container was created"
        );
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon, the loopback registry and OI_FN_FIXTURE"]
    async fn a_tied_function_whose_lease_never_fetched_the_image_is_refused() {
        // Another tenant's copy never counts: this lease's copy is empty here.
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let svc = tied_service(layers, 65, 128);
        live(&svc, 65);
        let docker = Docker::connect_with_local_defaults().unwrap();
        let res = svc.invoke(TENANT, 65, [16; 16], b"hi", 20_000).await;
        match res {
            Err(InvokeError::TargetFailed(message)) => assert_eq!(message, TIE_REFUSED),
            other => panic!("an unfetched image must be refused, got {other:?}"),
        }
        assert_eq!(
            containers_for(&docker, 65).await,
            0,
            "no container was created"
        );
    }

    #[test]
    fn the_sandbox_settings_are_the_ones_the_design_names() {
        let docker = Docker::connect_with_local_defaults().unwrap();
        let hc = DockerFunctionTarget::new(docker, REFERENCE, 256).host_config();
        assert_eq!(hc.network_mode.as_deref(), Some("none"));
        assert_eq!(hc.readonly_rootfs, Some(true));
        assert_eq!(hc.cap_drop, Some(vec!["ALL".to_string()]));
        assert_eq!(
            hc.security_opt,
            Some(vec!["no-new-privileges:true".to_string()])
        );
        assert_eq!(hc.pids_limit, Some(FUNCTION_PIDS_LIMIT));
        assert_eq!(hc.nano_cpus, Some(FUNCTION_NANO_CPUS));
        assert_eq!(hc.memory, Some(256 * 1024 * 1024));
        assert_eq!(hc.memory_swap, hc.memory, "no swap beyond the memory cap");
    }

    #[test]
    fn a_declared_reference_parses_by_its_digest() {
        let hex = "76a72d5cd34dd8bf25fee8099ab48c1cff83d0fc47dd32515265b3e5ceb2c2d1";
        let reference = format!("e2e-function@sha256:{hex}");
        let from_reference = super::parse_declared_digest(&reference).unwrap();
        let from_digest = super::parse_declared_digest(&format!("sha256:{hex}")).unwrap();
        assert_eq!(from_reference, from_digest);
        assert!(super::parse_declared_digest("e2e-function@sha256:not-hex").is_err());
    }

    #[test]
    fn the_daemon_match_needs_this_mirrors_exact_reference() {
        let hex = "76a72d5cd34dd8bf25fee8099ab48c1cff83d0fc47dd32515265b3e5ceb2c2d1";
        let name = "d8ecef748f7d1e72913c945932fffb16";
        let own = format!("127.0.0.1:5055/{name}@sha256:{hex}");
        let held = vec![own.clone()];
        assert!(super::daemon_holds_reference(&held, &own));
        let other_name = format!("127.0.0.1:5055/{}@sha256:{hex}", "0".repeat(32));
        assert!(!super::daemon_holds_reference(&held, &other_name));
        let other_mirror = format!("127.0.0.1:6000/{name}@sha256:{hex}");
        assert!(!super::daemon_holds_reference(&held, &other_mirror));
    }
}

/// The text of a pull error. A stream error from the daemon carries its message in the error
/// value, but its own Display drops it: "Docker stream error" alone hid the cause for runs, so the
/// message is kept.
pub fn pull_error_detail(error: &bollard::errors::Error) -> String {
    match error {
        bollard::errors::Error::DockerStreamError { error } => {
            format!("Docker stream error: {error}")
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod pull_error_tests {
    use super::*;

    #[test]
    fn a_stream_error_keeps_the_daemon_message() {
        let error = bollard::errors::Error::DockerStreamError {
            error: "unsupported media type".to_string(),
        };
        let text = pull_error_detail(&error);
        assert!(text.contains("Docker stream error"), "{text}");
        assert!(text.contains("unsupported media type"), "{text}");
    }
}
