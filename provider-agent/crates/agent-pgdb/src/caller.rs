//! The caller that takes a database block (field 19 of a verified spec, ADR-058 tenant side,
//! amendment 3 section 1) to a placement. Off by default: while the flag is off, a spec that sets
//! field 19 is refused, and nothing is created.

use crate::{provision, validate_image, PgError, PgInstance, PgSpec, Placement};
use agent_api::proto::DatabaseBlock;
use agent_core::epoch_fence::{EpochFence, Observation};
use agent_core::tenant::TenantAccount;
use agent_executor::{ContainerEngine, DiskQuota, SecretStore, TenantNetworkPolicy};
use uuid::Uuid;

/// The read of the finalized epoch record for this database (ADR-044 amendment 3). A fake
/// stands in until the epoch pallet is on main.
pub trait EpochReader: Send + Sync {
    fn finalized(&self) -> Result<Observation<String>, PgError>;
}

/// What the caller needs from the Agent: the flag, the container layer limit, the fence's
/// staleness bound, the epoch reader and the tenant placement decision.
pub struct DatabasePath<'a> {
    /// The flag (off by default). While off, any database block is refused.
    pub enabled: bool,
    /// Limit of the container's writable layer; the volume limit is the block's `storage_bytes`.
    pub container_bytes: i64,
    /// Staleness bound of the write fence, in milliseconds.
    pub max_staleness_ms: u64,
    pub epochs: &'a dyn EpochReader,
    /// The executor's tenant network policy: the only source of a placement (ADR-079 §6).
    pub policy: &'a TenantNetworkPolicy,
}

/// Refuses a block while the flag is off. `Ok(false)` means the spec has no database.
pub fn gate(path: &DatabasePath, block: Option<&DatabaseBlock>) -> Result<bool, PgError> {
    match block {
        None => Ok(false),
        Some(_) if !path.enabled => Err(PgError::Refused(
            "managed databases are off on this Agent (ADR-058): the spec's database block is refused"
                .into(),
        )),
        Some(_) => Ok(true),
    }
}

/// Checks the block's Stage 1 shape and builds the database spec from it.
pub fn spec_from_block(
    block: &DatabaseBlock,
    workload_id: Uuid,
    container_bytes: i64,
) -> Result<PgSpec, PgError> {
    if block.engine != "postgresql" {
        return Err(PgError::Refused(
            "only engine postgresql is accepted".into(),
        ));
    }
    if block.version != 18 {
        return Err(PgError::Refused("only PostgreSQL 18 is accepted".into()));
    }
    if block.members != 1 {
        return Err(PgError::Refused("Stage 1 accepts one member only".into()));
    }
    validate_image(&block.image)?;
    if block.server_key.len() != 32 {
        return Err(PgError::Refused("the server key is 32 bytes".into()));
    }
    if block.storage_bytes == 0 || block.memory_bytes <= 0 || block.nano_cpus <= 0 {
        return Err(PgError::Refused(
            "storage, memory and CPU must be positive".into(),
        ));
    }
    if block.pids_limit <= 0 || container_bytes <= 0 {
        return Err(PgError::Refused(
            "pids and container limits must be positive".into(),
        ));
    }
    let storage_bytes = i64::try_from(block.storage_bytes)
        .map_err(|_| PgError::Refused("storage_bytes is too large".into()))?;
    Ok(PgSpec {
        workload_id,
        image: block.image.clone(),
        volume_name: format!("openinfra-pgdata-{workload_id}"),
        memory_bytes: block.memory_bytes,
        nano_cpus: block.nano_cpus,
        pids_limit: block.pids_limit,
        disk_limits: DiskQuota {
            container_bytes,
            volume_bytes: storage_bytes,
        },
        username: block.username.clone(),
        database: block.database.clone(),
    })
}

/// A password the Agent generates for the database role: 256 random bits, hex.
fn generated_password() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Places a database for a verified spec: refuses while the flag is off, checks the block, reads
/// the finalized epoch, then provisions on the tenant's network. `tenant` must come from the
/// verified spec (`VerifiedSpec::tenant`), never from a request field. Returns the instance and the
/// fence that `start` checks. `Ok(None)` when the spec has no database.
pub async fn place(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    path: &DatabasePath<'_>,
    block: Option<&DatabaseBlock>,
    workload_id: Uuid,
    tenant: TenantAccount,
    now_ms: u64,
) -> Result<Option<(PgInstance, EpochFence<String>)>, PgError> {
    let Some(block) = block else {
        return Ok(None);
    };
    gate(path, Some(block))?;
    let spec = spec_from_block(block, workload_id, path.container_bytes)?;
    let observed = path.epochs.finalized()?;
    let mut fence = EpochFence::new(observed.writer.clone(), path.max_staleness_ms);
    fence.observe(observed, now_ms).map_err(PgError::Fenced)?;
    let placement = Placement::for_verified_tenant(path.policy, tenant)?;
    let password = generated_password();
    let instance = provision(engine, store, &spec, &password, &placement).await?;
    Ok(Some((instance, fence)))
}
