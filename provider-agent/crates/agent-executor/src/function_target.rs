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
}

/// The refusal when no grant serves the image. It names the rule and nothing about other tenants.
pub const TIE_REFUSED: &str =
    "the function image is not held for this lease (ADR-077): refused until the tenant's image is fetched for it";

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
        let Some(tie) = &self.tie else {
            return Err(TIE_REFUSED.to_string());
        };
        let digest = self
            .image
            .rsplit_once('@')
            .and_then(|(_, digest)| Digest::parse(digest).ok())
            .ok_or_else(|| TIE_REFUSED.to_string())?;
        let serves = tie
            .layers
            .read()
            .map(|layers| layers.serves_manifest(tie.key, &digest))
            .unwrap_or(false);
        if serves {
            Ok(())
        } else {
            Err(TIE_REFUSED.to_string())
        }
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
        self.check_tie()?;
        if body.len() > MAX_INPUT_BYTES {
            return Err("input is larger than the function accepts".to_string());
        }
        let name = format!("oi-fn-{lease_id}-{}", hex(&rand_suffix()));
        let config = Config {
            image: Some(self.image.clone()),
            env: Some(vec![format!("OI_INVOKE_BODY={}", hex(body))]),
            network_disabled: Some(true),
            host_config: Some(self.host_config()),
            ..Default::default()
        };
        let created = self
            .docker
            .create_container(
                Some(CreateContainerOptions {
                    name: name.as_str(),
                    platform: None,
                }),
                config,
            )
            .await
            .map_err(|e| format!("create: {e}"))?;
        // From here the guard removes the container however this ends.
        let _cleanup = Cleanup {
            docker: self.docker.clone(),
            id: created.id.clone(),
        };
        self.docker
            .start_container::<String>(&created.id, None)
            .await
            .map_err(|e| format!("start: {e}"))?;
        // Every call creates and starts its own container (above) and removes it after
        // (the guard). So each call is a cold start: this build has no warm start, because
        // no container is reused between calls.
        tracing::info!(lease_id, container = %name, start = "cold", "function container started");
        let mut waits = self.docker.wait_container::<String>(&created.id, None);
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
            &created.id,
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

/// Live checks against a Docker daemon. They need the local test image
/// `openinfra-function-test:local` (a static binary that echoes, or sleeps
/// when its input starts with "sleep"). Run with `cargo test -- --ignored`.
/// Registers a verified function spec's function on the invocation service:
/// the Docker target for its digest-pinned image, with the function's own
/// duration cap and the lease's end (ADR-045 Amendment 5, ADR-061 Stage 1).
pub struct DockerFunctionRegistry {
    docker: Docker,
    service: std::sync::Arc<agent_core::invocation_service::InvocationService>,
    /// The lease layer records (ADR-077). `None` while the image layers mirror is off:
    /// then no function can be tied, and every call is refused.
    layers: Option<Arc<RwLock<LeaseLayers>>>,
}

impl DockerFunctionRegistry {
    pub fn new(
        docker: Docker,
        service: std::sync::Arc<agent_core::invocation_service::InvocationService>,
        layers: Option<Arc<RwLock<LeaseLayers>>>,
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
        if let (Some(layers), Some(tenant)) = (&self.layers, declaration.tenant) {
            target = target.with_tie(FunctionTie {
                layers: layers.clone(),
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

#[cfg(test)]
mod live_tests {
    use super::*;
    use agent_core::invocation_service::{InvocationService, InvokeError, ReservedFunction};
    use std::sync::Arc;

    const IMAGE: &str = "openinfra-function-test:local";
    const TENANT: [u8; 32] = [9; 32];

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

    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn one_function(memory_mb: u32) -> InvocationService {
        let docker = Docker::connect_with_local_defaults().unwrap();
        let target = DockerFunctionTarget::new(docker, IMAGE, memory_mb);
        let svc =
            InvocationService::new(vec![
                ReservedFunction::new(51, memory_mb, Arc::new(target)).unwrap()
            ]);
        // A function refuses invocations until its lease is marked live.
        assert!(svc.mark_live(51, now_unix()), "lease 51 is registered");
        svc
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon and the local test image"]
    async fn a_live_function_has_no_network() {
        let svc = one_function(128);
        let out = svc
            .invoke(TENANT, 51, [11; 16], b"net", 20_000)
            .await
            .unwrap();
        assert_eq!(out, b"no-network");
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon and the local test image"]
    async fn a_live_function_has_a_read_only_root() {
        let svc = one_function(128);
        let out = svc
            .invoke(TENANT, 51, [12; 16], b"write", 20_000)
            .await
            .unwrap();
        assert_eq!(out, b"readonly");
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon and the local test image"]
    async fn a_live_function_has_no_capabilities_and_no_new_privileges() {
        let svc = one_function(128);
        let out = svc
            .invoke(TENANT, 51, [13; 16], b"proc", 20_000)
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("CapEff:\t0000000000000000"), "{text}");
        assert!(text.contains("NoNewPrivs:\t1"), "{text}");
    }

    #[tokio::test]
    #[ignore = "needs a Docker daemon and the local test image"]
    async fn a_live_function_past_its_memory_cap_is_killed() {
        let svc = one_function(64);
        let res = svc.invoke(TENANT, 51, [14; 16], b"alloc", 20_000).await;
        assert!(
            matches!(res, Err(InvokeError::TargetFailed(_))),
            "a 200 MB allocation under a 64 MB cap must fail: {res:?}"
        );
    }

    #[test]
    fn the_sandbox_settings_are_the_ones_the_design_names() {
        let docker = Docker::connect_with_local_defaults().unwrap();
        let hc = DockerFunctionTarget::new(docker, IMAGE, 256).host_config();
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

    #[tokio::test]
    #[ignore = "needs a Docker daemon and the local test image"]
    async fn a_live_invocation_echoes_and_a_timeout_removes_its_container() {
        let docker = Docker::connect_with_local_defaults().unwrap();
        let target = DockerFunctionTarget::new(docker.clone(), IMAGE, 128);
        let f = ReservedFunction::new(41, 128, Arc::new(target)).unwrap();
        let svc = InvocationService::new(vec![f]);
        assert!(svc.mark_live(41, now_unix()), "lease 41 is registered");

        let out = svc
            .invoke(TENANT, 41, [1; 16], b"hello", 20_000)
            .await
            .unwrap();
        assert_eq!(out, b"hello");

        let started = std::time::Instant::now();
        let res = svc.invoke(TENANT, 41, [2; 16], b"sleep", 2_000).await;
        assert_eq!(res, Err(InvokeError::Timeout));
        assert!(started.elapsed() < std::time::Duration::from_secs(20));

        // The guard removes the container asynchronously; give it a moment.
        let mut left = containers_for(&docker, 41).await;
        for _ in 0..20 {
            if left == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            left = containers_for(&docker, 41).await;
        }
        assert_eq!(left, 0, "a timed-out function left its container behind");
    }
}
