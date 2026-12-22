//! Single-instance managed PostgreSQL (ADR-058 Stage 1, #350).
//!
//! One member, no replication. The container runs a PostgreSQL image pinned by
//! digest, its data sits on a named volume with a quota, its password comes
//! from the Agent's secret store and reaches the container as a file (never in
//! the environment), and it starts only if the epoch fence allows writes.
//! Backup and restore are not implemented here: `backup` returns
//! `PgError::NotImplemented`, never a fake success.

use agent_api::proto::SecretFile;
use agent_core::epoch_fence::{EpochFence, Refusal};
use agent_core::local_state::VolumeMount;
use agent_core::TenantAccount;
use agent_executor::{
    ContainerEngine, ContainerSpec, ExecutorError, SecretStore, TenantNetwork, TenantNetworkGrant,
    TenantNetworkPolicy, SECRETS_MOUNT_PATH,
};
use std::collections::HashMap;
use thiserror::Error;
use uuid::Uuid;

/// Where the official image reads its superuser password from (`*_FILE` convention).
pub const PASSWORD_FILE_ENV: &str = "POSTGRES_PASSWORD_FILE";
/// The secret name the password is stored under in the secret store.
pub const PASSWORD_SECRET_NAME: &str = "postgres_password";
/// Where PostgreSQL keeps its data inside the container.
pub const DATA_DIR: &str = "/var/lib/postgresql/data";

#[derive(Debug, Error)]
pub enum PgError {
    /// The same spec for the same lease was already placed (DP14): nothing new is created.
    #[error("the same spec for this lease was already placed; nothing new was created")]
    AlreadyPlaced,
    #[error("refused: {0}")]
    Refused(String),
    #[error("write fence refused the start: {0:?}")]
    Fenced(Refusal),
    #[error("container engine: {0}")]
    Engine(#[from] ExecutorError),
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgSpec {
    pub workload_id: Uuid,
    /// Must be `<repository>@sha256:<64 hex>`. A tag is refused.
    pub image: String,
    pub volume_name: String,
    pub memory_bytes: i64,
    pub nano_cpus: i64,
    pub pids_limit: i64,
    /// ADR-079: sizes of the container layer and of each volume. Required.
    pub disk_limits: agent_executor::DiskQuota,
    pub username: String,
    pub database: String,
}

/// Handle to a provisioned instance: the container id and the secret directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgInstance {
    pub container_id: String,
    pub workload_id: Uuid,
    /// The data volume the container mounts. The start passes it through the
    /// snapshot gate, so a pass that reads the database's data holds its start.
    pub volume_name: String,
}

/// The key a database's record, secret directory and backup are named by (DP10): the prefix
/// `pgdb-` and the database's UUID. A tenant's workload id is always a plain UUID, so the two spaces
/// cannot meet.
pub fn database_secret_key(workload: Uuid) -> String {
    format!("pgdb-{workload}")
}

/// Checks the image is pinned by digest.
pub fn validate_image(image: &str) -> Result<(), PgError> {
    let Some((repo, digest)) = image.split_once("@sha256:") else {
        return Err(PgError::Refused(
            "image must be pinned by sha256 digest".into(),
        ));
    };
    if repo.is_empty() || digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PgError::Refused(
            "image digest must be 64 hex characters".into(),
        ));
    }
    Ok(())
}

/// Accepts plain SQL identifiers only (no quoting, no injection surface).
fn validate_ident(kind: &str, value: &str) -> Result<(), PgError> {
    let ok = !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b == b'_' || (i > 0 && b.is_ascii_digit()));
    if ok {
        Ok(())
    } else {
        Err(PgError::Refused(format!(
            "{kind} must be a lowercase SQL identifier"
        )))
    }
}

/// Random 32-byte password, hex-encoded. Generated here, stored only in the secret store.
pub fn generate_password() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Builds the container spec. The password is never in `env`; only its file path is.
pub fn container_spec(
    spec: &PgSpec,
    secrets_dir: std::path::PathBuf,
    network: &TenantNetwork,
) -> ContainerSpec {
    let mut labels = HashMap::new();
    labels.insert("openinfra.kind".to_string(), "managed-postgres".to_string());
    labels.insert(
        "openinfra.workload".to_string(),
        database_secret_key(spec.workload_id),
    );
    ContainerSpec {
        // The tenant's own network, from `ContainerEngine::ensure_tenant_network` (ADR-079 §6).
        network: Some(network.clone()),
        name: format!("openinfra-pg-{}", spec.workload_id),
        image: spec.image.clone(),
        labels,
        memory_bytes: spec.memory_bytes,
        nano_cpus: spec.nano_cpus,
        pids_limit: spec.pids_limit,
        egress_mbps: 0,
        volume_mounts: vec![VolumeMount {
            volume_name: spec.volume_name.clone(),
            mount_path: DATA_DIR.to_string(),
            read_only: false,
        }],
        security_group_rules: None,
        secrets_dir: Some(secrets_dir),
        gpu_device_ids: Vec::new(),
        env: vec![
            format!("{PASSWORD_FILE_ENV}={SECRETS_MOUNT_PATH}/{PASSWORD_SECRET_NAME}"),
            format!("POSTGRES_USER={}", spec.username),
            format!("POSTGRES_DB={}", spec.database),
        ],
        cmd: Vec::new(),
        disk_quota: Some(spec.disk_limits),
    }
}

/// Where a database runs (ADR-079 §6): the grant for its tenant. A grant exists only when the
/// executor allows the tenant's own network (`TenantNetworkPolicy::grant`), so a placement cannot
/// name the shared network or an account the Agent refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    grant: TenantNetworkGrant,
}

impl Placement {
    /// The placement of a database for a verified tenant, through the executor's own policy
    /// (`DockerExecutor::tenant_policy`). Refused when the policy grants no network to that
    /// tenant. The tenant is the one the verified lease names, so the network is that tenant's.
    pub fn for_verified_tenant(
        policy: &TenantNetworkPolicy,
        tenant: TenantAccount,
    ) -> Result<Self, PgError> {
        policy
            .grant(Some(tenant))
            .map(|grant| Self { grant })
            .ok_or_else(|| {
                PgError::Refused(
                    "a database needs its tenant's own network: executor.tenant_networks is off, or the account is denied (ADR-079 §6)"
                        .into(),
                )
            })
    }

    /// The tenant this placement is for.
    pub fn tenant(&self) -> TenantAccount {
        self.grant.tenant()
    }
}

/// Provision: validate, check the placement, store the password as a secret, ensure the volume,
/// attach the tenant's network and create the container. The container is not started here.
/// Nothing is written or created on refusal.
pub async fn provision(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    spec: &PgSpec,
    password: &str,
    placement: &Placement,
) -> Result<PgInstance, PgError> {
    validate_image(&spec.image)?;
    validate_ident("username", &spec.username)?;
    validate_ident("database", &spec.database)?;
    create_database(engine, store, spec, password, placement).await
}

/// The container step of `provision`.
async fn create_database(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    spec: &PgSpec,
    password: &str,
    placement: &Placement,
) -> Result<PgInstance, PgError> {
    if password.is_empty() {
        return Err(PgError::Refused("an empty password is refused".into()));
    }
    if spec.disk_limits.container_bytes <= 0 || spec.disk_limits.volume_bytes <= 0 {
        return Err(PgError::Refused("disk limits must be positive".into()));
    }
    // ADR-079: the same checks as a workload deploy, before anything is written.
    engine.verify_isolation().await?;
    engine.verify_disk_quota().await?;
    let network = engine.ensure_tenant_network(&placement.grant).await?;
    let secrets_dir = store
        .materialize(
            &database_secret_key(spec.workload_id),
            &[SecretFile {
                name: PASSWORD_SECRET_NAME.to_string(),
                value: password.as_bytes().to_vec(),
            }],
        )
        .map_err(PgError::Engine)?;
    let outcome: Result<String, PgError> = async {
        engine
            .ensure_volume(&spec.volume_name, Some(spec.disk_limits.volume_bytes))
            .await?;
        Ok(engine
            .create(&container_spec(spec, secrets_dir, &network))
            .await?)
    }
    .await;
    match outcome {
        Ok(container_id) => Ok(PgInstance {
            container_id,
            workload_id: spec.workload_id,
            volume_name: spec.volume_name.clone(),
        }),
        Err(error) => {
            // A failed provision leaves no secret on disk: the container never existed.
            let _ = store.erase(&database_secret_key(spec.workload_id));
            Err(error)
        }
    }
}

/// Start only when the fence allows writes now. A refused fence never reaches the engine.
pub async fn start(
    engine: &dyn ContainerEngine,
    fence: &EpochFence<String>,
    instance: &PgInstance,
    now_ms: u64,
) -> Result<(), PgError> {
    fence.check_write(now_ms).map_err(PgError::Fenced)?;
    // The engine probes the network the container is on before starting it.
    engine
        .start(
            &instance.container_id,
            agent_core::gate::StartMounts::Volumes(&[instance.volume_name.as_str()]),
        )
        .await?;
    Ok(())
}

/// Clean stop: stop the container, remove it, erase its secret files. The
/// data volume stays, so a later start resumes the same data.
pub async fn stop(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    instance: &PgInstance,
) -> Result<(), PgError> {
    engine.stop(&instance.container_id).await?;
    engine.remove(&instance.container_id).await?;
    store
        .erase(&database_secret_key(instance.workload_id))
        .map_err(PgError::Engine)?;
    Ok(())
}

/// Stub: backup needs the snapshot format of ADR-057 and the object store (#58).
pub async fn backup(_instance: &PgInstance) -> Result<(), PgError> {
    Err(PgError::NotImplemented(
        "backup waits for ADR-057 snapshots and the object store",
    ))
}

pub mod backup;
pub mod caller;
pub mod rotate;

#[cfg(test)]
mod tests;
