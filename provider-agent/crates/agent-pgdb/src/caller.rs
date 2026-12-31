//! The caller that takes a database block (field 19 of a verified spec, ADR-058 tenant side,
//! amendment 3 section 1) to a placement. Off by default: while the flag is off, a spec that sets
//! field 19 is refused, and nothing is created.

use crate::first_start::{first_start, FirstStart, MarkerRead, SetupRecord};
use crate::marker;
use crate::{validate_image, PgError, PgInstance, PgSpec, Placement};
use agent_api::proto::DatabaseBlock;
use agent_api::proto::SecretFile;
use agent_core::epoch_fence::{EpochFence, Observation};
use agent_core::local_state::Reservation;
use agent_core::local_state::{
    LocalState, VerifiedDeploy, VolumeMount, VolumeRetention, WorkloadPhase, WorkloadRecord,
    WorkloadRuntime,
};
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
    /// This Agent's own account, from its identity key. The write gate compares the chain's
    /// designated writer with this value, never with the writer the record names.
    pub me: String,
    /// The flag (off by default). While off, any database block is refused.
    pub enabled: bool,
    /// Limit of the container's writable layer; the volume limit is the block's `storage_bytes`.
    pub container_bytes: i64,
    /// Staleness bound of the write fence, in milliseconds.
    pub max_staleness_ms: u64,
    /// wall-clock seconds (Unix time) for lease ends and retention dates. The write fence uses
    /// `now_ms`, a monotonic clock, so a clock set back cannot keep an old writer writing.
    pub wall_unix: i64,
    pub epochs: &'a dyn EpochReader,
    /// The chain's genesis hash: a setup record and a marker carry it.
    pub genesis: [u8; 32],
    /// when set, the gate reads each database's own epoch from the board, not `epochs`.
    pub board: Option<&'a crate::epoch_source::EpochBoard>,
    /// the executor's operation lock. A gate step holds it, so a tenant's stop or a lease end cannot
    /// interleave with the gate's read and write of the same record. `None` in tests with no executor.
    pub operations: Option<&'a tokio::sync::Mutex<()>>,
    /// The executor's tenant network policy: the only source of a placement (ADR-079 §6).
    pub policy: &'a TenantNetworkPolicy,
    /// The Agent's local state: a database is recorded under its lease here, so the lease-end
    /// sweep, the capacity count and a restart see it.
    pub state: &'a LocalState,
    /// The Docker capacity ceiling (`max_workloads`). A database takes one slot like a workload.
    pub max_workloads: usize,
    /// The disk this Agent offers, in bytes. A placement is refused before anything is created
    /// when its volume, with every database volume already held or retained, would not fit
    /// (ADR-075 Amendment 1). The offer is refreshed only at start, so this check is the local
    /// guard in between.
    pub disk_capacity_bytes: i64,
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

/// The smallest database volume, 1 GiB: the unit that a lease's storage is ordered in.
pub const MIN_DATABASE_STORAGE_BYTES: u64 = 1 << 30;
/// The most processes that a database's container may have. `tenantctl` orders 256.
pub const MAX_DATABASE_PIDS: i64 = 512;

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
    // ADR-075 Amendment 2: the group id names the database's epoch record; without a valid one
    // the record cannot be found, so the block is refused.
    agent_chain::epoch_reader::check_group_id(&block.group_id)
        .map_err(|reason| PgError::Refused(format!("the database group id: {reason}")))?;
    if block.members != 1 {
        return Err(PgError::Refused("Stage 1 accepts one member only".into()));
    }
    validate_image(&block.image)?;
    if !block.reuse_lease_id.is_empty() {
        // ADR-075 Amendment 1: taking over a retained volume is not accepted by this Agent yet.
        return Err(PgError::Refused(
            "reusing a retained database volume is not accepted by this Agent yet".into(),
        ));
    }
    if block.server_key.len() != 32 {
        return Err(PgError::Refused("the server key is 32 bytes".into()));
    }
    if block.storage_bytes == 0 || block.memory_bytes <= 0 || block.nano_cpus <= 0 {
        return Err(PgError::Refused(
            "storage, memory and CPU must be positive".into(),
        ));
    }
    if block.nano_cpus < agent_executor::MIN_NANO_CPUS {
        return Err(PgError::Refused("CPU must be at least 0.01 core".into()));
    }
    if block.storage_bytes < MIN_DATABASE_STORAGE_BYTES {
        return Err(PgError::Refused("a database takes at least 1 GiB".into()));
    }
    if block.pids_limit > MAX_DATABASE_PIDS {
        return Err(PgError::Refused(format!(
            "a database may have {MAX_DATABASE_PIDS} processes at most"
        )));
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
        // the record id names the volume, the same name the start and the sweep use.
        volume_name: agent_core::local_state::database_volume_name(&crate::database_secret_key(
            workload_id,
        )),
        memory_bytes: block.memory_bytes,
        nano_cpus: block.nano_cpus,
        pids_limit: block.pids_limit,
        disk_limits: DiskQuota {
            container_bytes,
            volume_bytes: storage_bytes,
        },
        username: block.username.clone(),
        database: block.database.clone(),
        name_id: None,
    })
}

/// ADR-075 Amendment 1 (as amended for): how many database volumes one tenant may hold on one
/// provider, live and retained together. Counting both at placement means leases that end together
/// cannot take the tenant past this number.
pub const MAX_DATABASE_VOLUMES_PER_TENANT: usize = 4;

/// The key the database's volume, container and secret directory are named from.
pub fn database_key(tenant: &TenantAccount, lease_id: &str) -> Uuid {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"openinfra-pg-key-v1");
    h.update(tenant.account());
    h.update((lease_id.len() as u64).to_be_bytes());
    h.update(lease_id.as_bytes());
    let digest = h.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // A UUIDv4-shaped value, so it reads like the other workload keys.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// A password the Agent generates for the database role: 256 random bits, hex.
fn generated_password() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Places a database for a verified spec: refuses while the flag is off, checks the block, reads
/// the finalized epoch, then provisions on the tenant's network. `tenant` must come from the
/// verified spec (`VerifiedSpec::tenant`), never from a request field. Returns the instance and the
/// fence that `start` checks. `Ok(None)` when the spec has no database.
// Eight arguments: each is a distinct input the placement needs (engine, secrets, the path's
// policy and state, the block, the lease and its end, the verified tenant, the clock).
#[allow(clippy::too_many_arguments)]
pub async fn place(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    path: &DatabasePath<'_>,
    block: Option<&DatabaseBlock>,
    lease_id: &str,
    lease_end: i64,
    resource_hash: [u8; 32],
    tenant: TenantAccount,
    now_ms: u64,
) -> Result<Option<(PgInstance, EpochFence<String>)>, PgError> {
    // The wrapper keeps the rule off: only the admission path, which reads the finalized lease, turns it on.
    place_with_material(
        engine,
        store,
        path,
        block,
        lease_id,
        None,
        lease_end,
        false,
        resource_hash,
        tenant,
        now_ms,
        &[],
    )
    .await
}

/// `place` with the tenant's database files from the sealed spec (see `provision_with_material`).
/// `customer_workload_id` is the workload id of the verified spec: it names the database on its network. `None`
/// (tests) gives it no name.
#[allow(clippy::too_many_arguments)]
pub async fn place_with_material(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    path: &DatabasePath<'_>,
    block: Option<&DatabaseBlock>,
    lease_id: &str,
    customer_workload_id: Option<&str>,
    lease_end: i64,
    lease_active: bool,
    resource_hash: [u8; 32],
    tenant: TenantAccount,
    now_ms: u64,
    material: &[agent_api::proto::SecretFile],
) -> Result<Option<(PgInstance, EpochFence<String>)>, PgError> {
    let Some(block) = block else {
        return Ok(None);
    };
    // a placement holds the operation lock, so a gate pass cannot start a container that a
    // withdraw or a placement is working on.
    let mut guard = match path.operations {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    gate(path, Some(block))?;
    let key = database_key(&tenant, lease_id);
    let mut spec = spec_from_block(block, key, path.container_bytes)?;
    // DR5: the signed pin, the certificate and the key are checked on every placement,
    // before anything is created. A missing secret is a refusal, never a skipped check.
    let server_cert = material
        .iter()
        .find(|f| f.name == crate::SERVER_CERT_NAME)
        .ok_or_else(|| PgError::Refused("the server certificate is missing".into()))?;
    let server_key = material
        .iter()
        .find(|f| f.name == crate::SERVER_KEY_NAME)
        .ok_or_else(|| PgError::Refused("the server key is missing".into()))?;
    crate::rules::check_server_identity(&server_cert.value, &server_key.value, &block.server_key)?;
    if let Some(id) = customer_workload_id {
        let name_id = crate::database_name_id(id)?;
        if let Some(cert) = material.iter().find(|f| f.name == crate::SERVER_CERT_NAME) {
            crate::check_server_name(&cert.value, name_id)?;
        }
        spec.name_id = Some(name_id);
    }
    let observed = path.epochs.finalized()?;
    let mut fence = EpochFence::new(path.me.clone(), path.max_staleness_ms);
    fence
        .observe(observed.clone(), now_ms)
        .map_err(PgError::Fenced)?;
    // the record must name this Agent as the writer, or nothing is created.
    fence.check_write(now_ms).map_err(PgError::Fenced)?;
    let placement = Placement::for_verified_tenant(path.policy, tenant)?;
    // the database takes its capacity slot and its lease end before anything is created.
    // A refused reservation creates nothing.
    // ADR-075 Amendment 1: live and retained volumes of one tenant on this provider, together,
    // at most four. Nothing is created past the cap.
    // FS16: this database's own entry, left by an earlier attempt, is not counted against itself.
    let own_id = crate::database_secret_key(spec.workload_id);
    let retained = path
        .state
        .volume_retentions()
        .map_err(|error| PgError::Refused(format!("the volumes are not read: {error}")))?;
    let held_by_tenant = retained
        .iter()
        .filter(|(id, entry)| *id != own_id && entry.tenant == tenant.account())
        .count();
    if held_by_tenant >= MAX_DATABASE_VOLUMES_PER_TENANT {
        return Err(PgError::Refused(
            "this tenant already holds the maximum of database volumes on this provider \
             (ADR-075 Amendment 1)"
                .into(),
        ));
    }
    // FS16: the bytes this database's own entry holds are not counted against itself either.
    let own_bytes: i64 = retained
        .iter()
        .filter(|(id, _)| *id == own_id)
        .map(|(_, entry)| entry.volume_bytes.max(0))
        .sum();
    let held = path
        .state
        .database_volume_bytes_held()
        .map_err(|error| PgError::Refused(format!("the disk is not read: {error}")))?
        .saturating_sub(own_bytes);
    if held.saturating_add(spec.disk_limits.volume_bytes) > path.disk_capacity_bytes {
        return Err(PgError::Refused(
            "this Agent's disk does not fit the database's volume beside the volumes it already \
             holds or retains (ADR-075 Amendment 1); nothing was created"
                .into(),
        ));
    }
    let record = database_record(block, &spec, lease_id, lease_end, resource_hash, &tenant);
    // ADR-075 Amendment 2: one database per (tenant, group id) on this Agent. Checked before anything is
    // reserved; claimed below, just before the container is created.
    let group = agent_chain::epoch_reader::check_group_id(&block.group_id)
        .map_err(|reason| PgError::Refused(format!("the database group id: {reason}")))?;
    if let Some(holder) = path
        .state
        .database_group_holder(&tenant.account(), &group)
        .map_err(|error| PgError::Refused(format!("the group claims are not read: {error}")))?
    {
        if holder != record.workload_id {
            return Err(PgError::Refused(
                "this Agent already holds a database for this tenant and group id (ADR-075 Amendment 2)"
                    .into(),
            ));
        }
    }
    // a volume that exists for a database no record names is kept; nothing is created over it.
    if path.state.workload(&record.workload_id).is_err()
        && engine
            .volume_exists(&spec.volume_name)
            .await
            .map_err(PgError::Engine)?
    {
        return Err(PgError::Refused(
            "a volume exists for this database and no record names it: kept, not wiped".into(),
        ));
    }
    match path
        .state
        .reserve_workload(&record, path.max_workloads)
        .map_err(|error| PgError::Refused(format!("the database is not recorded: {error}")))?
    {
        Reservation::New => {}
        // the same spec for the same lease was placed before. Nothing new is created; the
        // admission treats this as already done.
        Reservation::Existing => {
            match recover_unfinished(
                engine,
                store,
                path,
                &placement,
                &spec,
                &record,
                lease_number(lease_id),
                lease_active,
            )
            .await?
            {
                Recovered::Served(instance) => {
                    let mut record = record;
                    record.container_id = Some(instance.container_id.clone());
                    record.phase = WorkloadPhase::Starting;
                    path.state.store_workload(&record).map_err(|error| {
                        PgError::Refused(format!("the database is not recorded: {error}"))
                    })?;
                    return Ok(Some((instance, fence)));
                }
                // DP20: placed again as new, the record is written as new too, so the setup's own
                // re-check reads Provisioning, not the phase the withdraw left.
                Recovered::Fresh => {
                    take_slot_again(path, &record)?;
                    path.state.store_workload(&record).map_err(|error| {
                        PgError::Refused(format!("the database is not recorded: {error}"))
                    })?;
                }
            }
        }
    }
    // The volume is named before anything is created, so a lease-end stop can find and keep it.
    let key = record.workload_id.clone();
    path.state
        .begin_volume_retention(
            &key,
            &VolumeRetention {
                tenant: tenant.account(),
                volume_name: spec.volume_name.clone(),
                retained_until: None,
                volume_bytes: spec.disk_limits.volume_bytes,
                chain_period_secs: 0,
                chain_until: None,
            },
        )
        .map_err(|error| PgError::Refused(format!("the database is not recorded: {error}")))?;
    let password = generated_password();
    if !path
        .state
        .claim_database_group(&tenant.account(), &group, &key)
        .map_err(|error| PgError::Refused(format!("the group claim is not recorded: {error}")))?
    {
        return Err(PgError::Refused(
            "this Agent already holds a database for this tenant and group id (ADR-075 Amendment 2)"
                .into(),
        ));
    }
    // the marker goes down before the container is created, so a crash in between still counts as ran.
    path.state
        .note_container_created(&key)
        .map_err(|error| PgError::Refused(format!("the database is not recorded: {error}")))?;
    // the setup run is outside the operation lock; back under it, the state is read again.
    let recheck = || recheck_under_lock(path, &key, &observed);
    // The record and the marker carry a 64-bit lease: the first eight bytes of the lease id's SHA-256.
    let lease_number: u64 = lease_number(lease_id);
    let marks = CallerMarks {
        state: path.state,
        workload: key.to_string(),
        genesis: path.genesis,
        lease: lease_number,
    };
    match crate::provision_with_material_stepped(
        engine,
        store,
        &spec,
        &password,
        &placement,
        material,
        path.operations,
        &mut guard,
        &recheck,
        &marks,
    )
    .await
    {
        Ok(instance) => {
            let mut record = record;
            record.container_id = Some(instance.container_id.clone());
            record.phase = WorkloadPhase::Starting;
            path.state.store_workload(&record).map_err(|error| {
                PgError::Refused(format!("the database is not recorded: {error}"))
            })?;
            Ok(Some((instance, fence)))
        }
        Err(error) => {
            // Nothing is kept for a failed create: its volume, if any, goes, and the record holds
            // no slot (Failed without a container).
            // a volume that cannot be removed keeps its entry with a deadline, so it still counts
            // against the cap and the disk, and the wipe pass retries it.
            if crate::keeps_volume(&error) {
                // the setup may still write to the volume, so nothing is removed or released: the
                // volume keeps its entry with a deadline.
                let until =
                    path.wall_unix + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS;
                let _ =
                    path.state
                        .end_database_retention(&key, Some(tenant.account()), true, until);
            } else {
                match engine.remove_volume_securely(&spec.volume_name).await {
                    Ok(()) => {
                        let _ = path.state.end_volume_retention(&key);
                        // the volume is gone, so the creation marker goes with it.
                        let _ = path.state.forget_container_created(&key);
                        // the volume is gone, so the setup record goes with it.
                        let _ = path.state.forget_setup_record(&key);
                    }
                    Err(_) => {
                        let until = path.wall_unix
                            + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS;
                        let _ = path.state.end_database_retention(
                            &key,
                            Some(tenant.account()),
                            true,
                            until,
                        );
                    }
                }
                let _ = path.state.release_database_groups_of(&key);
            }
            let mut record = record;
            // a database its tenant stopped keeps that phase.
            record.phase = match path.state.workload(&key) {
                Ok(current) if current.phase == WorkloadPhase::Stopped => WorkloadPhase::Stopped,
                _ => WorkloadPhase::Failed,
            };
            let _ = path.state.store_workload(&record);
            Err(error)
        }
    }
}

/// A withdrawn database holds no slot, and a reservation of its existing record does not count one. So it
/// takes a free slot again here, through the rule for a failed record, or it stays withdrawn.
fn take_slot_again(path: &DatabasePath<'_>, record: &WorkloadRecord) -> Result<(), PgError> {
    let refused = |error: agent_core::local_state::LocalStateError| {
        PgError::Refused(format!("the database is not recorded: {error}"))
    };
    let mut ended = path.state.workload(&record.workload_id).map_err(refused)?;
    if ended.phase != WorkloadPhase::Stopped {
        return Ok(());
    }
    ended.phase = WorkloadPhase::Failed;
    path.state.store_workload(&ended).map_err(refused)?;
    if let Err(error) = path.state.reserve_workload(record, path.max_workloads) {
        ended.phase = WorkloadPhase::Stopped;
        path.state.store_workload(&ended).map_err(refused)?;
        return Err(refused(error));
    }
    Ok(())
}

/// The lease number a record and a marker carry: the first eight bytes of the lease id's SHA-256.
fn lease_number(lease_id: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(lease_id.as_bytes());
    u64::from_be_bytes(digest[..8].try_into().expect("eight bytes"))
}

/// What a re-entry for an existing database leaves to the placement.
enum Recovered {
    /// The setup had completed on disk: the serving container is made from the kept secrets.
    Served(PgInstance),
    /// The unfinished setup was undone, or left no data: the placement goes on as a new one.
    Fresh,
}

/// Re-entry for a database whose workload record already exists. A finished setup is
/// `AlreadyPlaced`. A setup that began and did not finish is decided by its marker, read only from a volume
/// that exists (a helper would create an empty one): a matching marker serves the database from its kept
/// secrets; an absent marker sets the database up again, its data wiped first and its record removed after.
/// Anything unclear keeps the volume and refuses.
#[allow(clippy::too_many_arguments)]
async fn recover_unfinished(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    path: &DatabasePath<'_>,
    placement: &Placement,
    spec: &PgSpec,
    record: &WorkloadRecord,
    lease: u64,
    lease_active: bool,
) -> Result<Recovered, PgError> {
    let state_error = |error: agent_core::local_state::LocalStateError| {
        PgError::Refused(format!("the setup record is not read: {error}"))
    };
    let volume_present = engine
        .volume_exists(&spec.volume_name)
        .await
        .map_err(PgError::Engine)?;
    // The container id as the Agent stored it. The record passed in is the new one, with no id yet.
    let stored = path
        .state
        .workload(&record.workload_id)
        .map_err(state_error)?;
    let stored_container = stored.container_id;
    // Stopped (DP20, FS26): answered as placed, except the narrow rule below.
    let stopped = stored.phase == WorkloadPhase::Stopped;
    let stored_lease = stored.lease_id.clone();
    let setup_record = path
        .state
        .setup_record(&record.workload_id)
        .map_err(state_error)?;
    if stopped {
        // DP20, narrow rule: a withdrawn database is placed again only when nothing of it remains, under
        // the same lease, and that lease is live on the finalized chain. Any doubt is the rule on main:
        // already placed. FS26: a stopped record whose secret material remains is already placed.
        let secrets_remain = store
            .dir_for(&crate::database_secret_key(spec.workload_id))
            .exists()
            || store
                .dir_for(&crate::database_marker_secret_key(spec.workload_id))
                .exists();
        let nothing_left = setup_record.is_none()
            && stored_container.is_none()
            && !volume_present
            && !secrets_remain
            && stored_lease == record.lease_id
            && lease_active;
        return if nothing_left {
            Ok(Recovered::Fresh)
        } else {
            Err(PgError::AlreadyPlaced)
        };
    }
    let setup =
        match setup_record {
            Some(setup) => setup,
            // FS15 (a): no setup record and no volume, and no serving container stored: nothing was
            // created for this database, so the placement goes on as a new one.
            None if !volume_present && stored_container.is_none() => return Ok(Recovered::Fresh),
            None if volume_present => return Err(PgError::Refused(
                "a volume exists for this database and no setup record names it: kept, not wiped"
                    .into(),
            )),
            None => return Err(PgError::AlreadyPlaced),
        };
    // FS15 (b): a completed setup whose serving container id was never stored goes on to the
    // marker check and the serve below. A stored id means the database is already served.
    if setup.complete && stored_container.is_some() {
        return Err(PgError::AlreadyPlaced);
    }
    let marker_read = if volume_present {
        let expected = marker::expected_bytes_for(&marker::expected_bytes(&path.genesis, lease));
        let expected_dir = store
            .materialize_with(
                &crate::database_marker_secret_key(spec.workload_id),
                &[SecretFile {
                    name: marker::EXPECTED_NAME.to_string(),
                    value: expected,
                }],
                &[],
            )
            .map_err(PgError::Engine)?;
        let run_as = crate::database_run_as(engine, &spec.image).await?;
        let check = marker::check_spec(
            &spec.image,
            &spec.volume_name,
            expected_dir,
            &format!("openinfra-pgmarker-check-{}", spec.workload_id),
            &run_as,
            spec.disk_limits,
        );
        let read = marker::check(engine, &check, &spec.volume_name).await;
        let _ = store.erase(&crate::database_marker_secret_key(spec.workload_id));
        read.map_err(PgError::Engine)?
    } else {
        MarkerRead::Absent
    };
    let decision = first_start(
        Some(SetupRecord {
            complete: setup.complete,
            genesis: setup.genesis,
            lease: setup.lease,
        }),
        &path.genesis,
        lease,
        marker_read,
        volume_present,
    );
    match decision {
        FirstStart::Refuse(reason) => Err(PgError::Refused(format!(
            "{reason}; the database is not served"
        ))),
        FirstStart::Serve => {
            let secrets_dir = store.dir_for(&crate::database_secret_key(spec.workload_id));
            if !secrets_dir.is_dir() {
                return Err(PgError::Refused(
                    "the setup completed but its secrets are gone: kept, not served".into(),
                ));
            }
            path.state
                .note_setup_complete(&record.workload_id, &path.genesis, lease)
                .map_err(state_error)?;
            let network = engine
                .ensure_tenant_network(&placement.grant)
                .await
                .map_err(PgError::Engine)?;
            let run_as = crate::database_run_as(engine, &spec.image).await?;
            let serving = crate::container_spec(spec, secrets_dir, &network, &run_as);
            // FS15 (b): a serving container of this name left by an earlier serve that never stored its id
            // would refuse the create for ever, so it is removed first.
            for found in engine
                .database_setup_containers()
                .await
                .map_err(PgError::Engine)?
            {
                if found.name == serving.name {
                    engine.remove(&found.id).await.map_err(PgError::Engine)?;
                }
            }
            let container_id = engine.create(&serving).await.map_err(PgError::Engine)?;
            Ok(Recovered::Served(PgInstance {
                container_id,
                workload_id: spec.workload_id,
                volume_name: spec.volume_name.clone(),
                recovered: true,
            }))
        }
        FirstStart::Setup { wipe } => {
            // The data goes before the record: a crash between the two keeps a started record and no data,
            // which the next re-entry decides again.
            if wipe {
                engine
                    .remove_volume_securely(&spec.volume_name)
                    .await
                    .map_err(|error| {
                        PgError::Refused(format!(
                            "the data cannot be wiped, so it is kept: {error}"
                        ))
                    })?;
            }
            path.state
                .end_volume_retention(&record.workload_id)
                .map_err(state_error)?;
            path.state
                .forget_container_created(&record.workload_id)
                .map_err(state_error)?;
            path.state
                .forget_setup_record(&record.workload_id)
                .map_err(state_error)?;
            Ok(Recovered::Fresh)
        }
    }
}

/// part 2: undoes a database placed for this lease, when the workload's own deploy under the same
/// lease fails. The container is stopped, the volume is removed, the secrets are erased, and the record
/// holds no slot. Nothing is undone silently: any step that fails returns an error, and the caller
/// must not report the placement as undone. Returns whether a database existed to withdraw.
pub async fn withdraw(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    path: &DatabasePath<'_>,
    tenant: &TenantAccount,
    lease_id: &str,
) -> Result<bool, PgError> {
    use agent_core::local_state::WorkloadPhase;
    // a withdraw holds the operation lock, as a gate pass does.
    let _operation = match path.operations {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let id = crate::database_secret_key(database_key(tenant, lease_id));
    let Ok(mut record) = path.state.workload(&id) else {
        return Ok(false);
    };
    // Item 5: a database that ever ran keeps its data until its retention deadline, also when its lease closes.
    // A container that surely never started is not a run; when in doubt, the data is kept.
    // a missing container id is not proof of a never-started database: the marker decides first.
    let ran = match record.container_id.clone() {
        Some(container) => !engine.never_started(&container).await.unwrap_or(false),
        None => path
            .state
            .container_was_created(&record.workload_id)
            .unwrap_or(true),
    };
    if let Some(container) = record.container_id.clone() {
        // a container that is already gone is stopped and removed already; the withdrawal goes on.
        match engine.stop(&container).await {
            Ok(()) | Err(agent_executor::ExecutorError::NotFound(_)) => {}
            Err(error) => {
                return Err(PgError::Refused(format!(
                    "the database could not be stopped: {error}"
                )))
            }
        }
        // a stopped container still holds its volume; it goes now, or the volume is never removable.
        match engine.remove(&container).await {
            Ok(()) | Err(agent_executor::ExecutorError::NotFound(_)) => {}
            Err(error) => {
                return Err(PgError::Refused(format!(
                    "the database container could not be removed: {error}"
                )))
            }
        }
    }
    // One function ends every database's retention (agent-core). A database that never started gets no
    // retention period; one that ran gets the full period, counted from now on the host and the chain.
    let until = if ran {
        path.wall_unix + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS
    } else {
        path.wall_unix
    };
    path.state
        .end_database_retention(&id, Some(tenant.account()), ran, until)
        .map_err(|error| PgError::Refused(format!("the retention is not recorded: {error}")))?;
    let volume = path
        .state
        .volume_retentions()
        .map_err(|error| PgError::Refused(format!("the volumes are not read: {error}")))?
        .into_iter()
        .find(|(entry_id, _)| entry_id == &id)
        .map(|(_, entry)| entry.volume_name);
    if let Some(volume) = volume.filter(|_| !ran) {
        engine
            .remove_volume_securely(&volume)
            .await
            .map_err(|error| {
                PgError::Refused(format!("the database volume could not be removed: {error}"))
            })?;
        path.state
            .end_volume_retention(&id)
            .map_err(|error| PgError::Refused(format!("the retention is not recorded: {error}")))?;
        // the volume is gone, so the creation marker goes with it.
        path.state
            .forget_container_created(&id)
            .map_err(|error| PgError::Refused(format!("the marker is not cleared: {error}")))?;
        // DP20: the volume is gone, so the setup record goes with it; a retry places it again as new.
        path.state.forget_setup_record(&id).map_err(|error| {
            PgError::Refused(format!("the setup record is not cleared: {error}"))
        })?;
    }
    // Item 5: a database that ran keeps its volume until the retention deadline, set now if no stop set it.
    // the CA key goes with the database, at its withdraw.
    store
        .erase(&crate::ca::database_ca_secret_key(database_key(
            tenant, lease_id,
        )))
        .map_err(|error| PgError::Refused(format!("the CA could not be erased: {error}")))?;
    store.erase(&id).map_err(|error| {
        PgError::Refused(format!("the database secrets could not be erased: {error}"))
    })?;
    path.state
        .release_database_groups_of(&id)
        .map_err(|error| PgError::Refused(format!("the group claim is not released: {error}")))?;
    record.container_id = None;
    record.phase = WorkloadPhase::Stopped;
    path.state
        .store_workload(&record)
        .map_err(|error| PgError::Refused(format!("the database is not recorded: {error}")))?;
    Ok(true)
}

/// re-checks the write gate for every live database of this Agent, against a fresh read of the
/// finalized epoch. A database whose Agent is no longer the writer, or whose epoch cannot be read, is
/// stopped. Its volume is kept for the retention: the writer that follows may need the data. The caller
/// runs this periodically and once after a restart. Returns the stopped database record ids.
/// One database's gate memory: its fence. Whether the gate stopped it is kept on disk
/// (`LocalState::mark_gate_stop`), so it survives an Agent restart.
#[derive(Clone)]
pub struct GateState {
    pub fence: EpochFence<String>,
    /// failed restarts after a pause, and the earliest time of the next one: the start loop's count and delays.
    pub restart_attempts: u32,
    pub next_restart_ms: u64,
}

/// one gate state per database, kept across passes.
pub type GateMemory = std::collections::HashMap<String, GateState>;

/// What one gate pass did: the databases it stopped and the ones it started again.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GatePass {
    pub stopped: Vec<String>,
    pub restarted: Vec<String>,
}

/// The phase of a record as it is stored now (: read again after an engine call).
fn phase_now(state: &LocalState, workload_id: &str) -> Option<WorkloadPhase> {
    state.workload(workload_id).ok().map(|record| record.phase)
}

/// The volume a database container mounts, derived from its record id (see `place`).
pub fn database_volume_name(workload_id: &str) -> String {
    agent_core::local_state::database_volume_name(workload_id)
}

/// whether the write fence of this database allows writes now, from the gate's own state.
pub fn gate_allows_writes(memory: &GateMemory, workload_id: &str, now_ms: u64) -> bool {
    memory
        .get(workload_id)
        .is_some_and(|state| state.fence.check_write(now_ms).is_ok())
}

/// the write gate, per database. A read that fails is retried, not treated as a stop; a
/// database stops only when its fence refuses writes: a finalized read that says another writer, an
/// epoch that went back, or the last observation older than the staleness bound. A stop is
/// reversible: it stops the container and keeps the volume and the secrets, and it starts no
/// retention clock, which belongs to the lease's end. When the fence allows writes again, a
/// database the gate stopped is started again. One failing database does not end the pass.
pub async fn recheck_write_gate(
    engine: &dyn ContainerEngine,
    store: &agent_executor::SecretStore,
    path: &DatabasePath<'_>,
    now_ms: u64,
    memory: &mut GateMemory,
) -> Result<GatePass, PgError> {
    recheck_write_gate_with_clock(engine, store, path, &move || now_ms, memory).await
}

/// The gate pass with the clock given by the caller. The clock is read again after each record's lock,
/// so the age of an observation counts the wait for the operation lock (DP37).
pub async fn recheck_write_gate_with_clock(
    engine: &dyn ContainerEngine,
    store: &agent_executor::SecretStore,
    path: &DatabasePath<'_>,
    clock: &(dyn Fn() -> u64 + Sync),
    memory: &mut GateMemory,
) -> Result<GatePass, PgError> {
    use agent_core::local_state::WorkloadPhase;
    let records: Vec<_> = path
        .state
        .workloads()
        .map_err(|error| PgError::Refused(format!("the records are not read: {error}")))?
        .into_iter()
        .filter(|record| agent_core::local_state::is_database_record_id(&record.workload_id))
        .collect();
    let mut stopped_by_gate: std::collections::HashSet<String> = path
        .state
        .gate_stopped_ids()
        .map_err(|error| PgError::Refused(format!("the gate record is not read: {error}")))?
        .into_iter()
        .collect();
    let mut pass = GatePass::default();
    let mut failures = Vec::new();
    for listed in records {
        // one lock for this record's read, engine call and write. The record is read again under
        // the lock; the listing made before the wait is not used for any decision or write.
        let _operation = match path.operations {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        // read after the lock: the wait for it is part of the observation's age.
        let now_ms = clock();
        let mut record = match path.state.workload(&listed.workload_id) {
            Ok(record) => record,
            Err(_) => continue,
        };
        // the gate does not write to a database of another chain until the operator confirms it.
        if path.state.is_from_another_chain(&record) {
            continue;
        }
        let state = memory
            .entry(record.workload_id.clone())
            .or_insert_with(|| GateState {
                fence: EpochFence::new(path.me.clone(), path.max_staleness_ms),
                restart_attempts: 0,
                next_restart_ms: 0,
            });
        // this database's own epoch read.
        let read = match path.board {
            Some(board) => board.finalized_for(&record.workload_id),
            None => path.epochs.finalized(),
        };
        let still_writer = match &read {
            // A finalized read that verifies moves the fence on; a read that says another writer or
            // an epoch that went back refuses it.
            // a read from a node one block behind is an old answer, not another writer: it counts as
            // no new observation. Another writer or a regressed epoch still refuses.
            Ok(observed) => match state.fence.observe(observed.clone(), now_ms) {
                Ok(()) => state.fence.check_write(now_ms).is_ok(),
                Err(agent_core::epoch_fence::Refusal::FinalityRegressed { .. }) => {
                    state.fence.check_write(now_ms).is_ok()
                }
                Err(_) => false,
            },
            // No new observation: the fence keeps its last one and only the staleness bound can stop it.
            Err(_) => state.fence.check_write(now_ms).is_ok(),
        };
        if let Some(board) = path.board {
            board.note_fence(&record.workload_id, still_writer);
        }
        let now_s = path.wall_unix;
        // A pause is always the gate's own, so one without its record (the write failed) is recorded now:
        // otherwise nothing would ever start this database again.
        if record.phase == WorkloadPhase::Fenced && !stopped_by_gate.contains(&record.workload_id) {
            match path.state.mark_gate_stop(&record.workload_id) {
                Ok(()) => {
                    stopped_by_gate.insert(record.workload_id.clone());
                }
                Err(error) => failures.push(format!(
                    "{}: stop not recorded: {error}",
                    record.workload_id
                )),
            }
        }
        match (record.phase, still_writer) {
            // The stop was recorded but not finished (the engine refused it, or the Agent died in between), and
            // a finalized read says this node is the writer: the record goes, or the start loop would leave the
            // database down for ever once its container stops.
            (WorkloadPhase::Starting | WorkloadPhase::Running, true)
                if read.is_ok() && stopped_by_gate.contains(&record.workload_id) =>
            {
                if let Err(error) = path.state.clear_gate_stop(&record.workload_id) {
                    failures.push(format!(
                        "{}: the old stop record is not cleared: {error}",
                        record.workload_id
                    ));
                }
            }
            (WorkloadPhase::Starting | WorkloadPhase::Running, false) => {
                // decide on the record as it is now, under the lock.
                if !matches!(
                    phase_now(path.state, &record.workload_id),
                    Some(WorkloadPhase::Starting | WorkloadPhase::Running)
                ) {
                    continue;
                }
                // the mark is written first, so a crash in between leaves a gate stop that is
                // known to be the gate's, never a tenant's stop that the gate would later undo.
                // DP50 / A, point 2: a record that cannot be written does not keep the container running. The
                // container is stopped anyway, and the error is reported; the pause is kept as far as it can be.
                let mark_error = path.state.mark_gate_stop(&record.workload_id).err();
                if let Some(container) = record.container_id.clone() {
                    if let Err(error) = engine.stop(&container).await {
                        failures.push(format!(
                            "{}: the container could not be stopped: {error}",
                            record.workload_id
                        ));
                        continue;
                    }
                }
                if let Some(error) = mark_error {
                    failures.push(format!(
                        "{}: stop not recorded: {error}",
                        record.workload_id
                    ));
                    // the phase is still set to paused below, as far as it can be written.
                    record.phase = WorkloadPhase::Fenced;
                    let _ = path.state.store_workload(&record);
                    continue;
                }
                // the record is read again after the engine call. A lease end or a tenant's stop
                // that happened meanwhile is final and is not overwritten by this pause.
                match phase_now(path.state, &record.workload_id) {
                    Some(WorkloadPhase::Starting | WorkloadPhase::Running) => {}
                    _ => continue,
                }
                // a pause, not a final stop. The phase says so; the lease's end and the
                // tenant's stop override it.
                record.phase = WorkloadPhase::Fenced;
                if let Err(error) = path.state.store_workload(&record) {
                    failures.push(format!("{}: not recorded: {error}", record.workload_id));
                    continue;
                }
                pass.stopped.push(record.workload_id.clone());
            }
            (WorkloadPhase::Fenced, true)
                if stopped_by_gate.contains(&record.workload_id)
                    && record.lease_end.is_none_or(|end| end > now_s) =>
            {
                // a lease end or a tenant's stop since the listing is final; nothing is started.
                if phase_now(path.state, &record.workload_id) != Some(WorkloadPhase::Fenced) {
                    continue;
                }
                let Some(container) = record.container_id.clone() else {
                    continue;
                };
                // the restarts of a paused database have the start loop's count and delays; after the
                // limit the gate leaves it to its owner.
                if now_ms < state.next_restart_ms {
                    continue;
                }
                // Docker that does not answer is not an attempt.
                let gone = match engine.inspect(&container).await {
                    Ok(_) => false,
                    Err(agent_executor::ExecutorError::NotFound(_)) => true,
                    Err(_) => continue,
                };
                if gone || state.restart_attempts >= crate::epoch_source::START_ATTEMPTS {
                    // The pause is over and the database cannot come back: Failed, like the start loop's limit.
                    record.phase = WorkloadPhase::Starting;
                    if path.state.store_workload(&record).is_ok() {
                        let _ = path.state.clear_gate_stop(&record.workload_id);
                        let _ = crate::epoch_source::fail_after_last_attempt(
                            path.state,
                            &record.workload_id,
                        );
                    }
                    continue;
                }
                // The old end is cleared before the start; nothing starts if it cannot be cleared.
                if let Err(error) = path.state.clear_volume_end(&record.workload_id) {
                    failures.push(format!(
                        "{}: the old retention end could not be cleared, so nothing is started: {error}",
                        record.workload_id
                    ));
                    continue;
                }
                let volume = database_volume_name(&record.workload_id);
                let started = match crate::prepare_start(
                    engine,
                    store,
                    &record.workload_id,
                    &container,
                )
                .await
                {
                    Ok(proof) => {
                        crate::start_checked(
                            engine,
                            proof,
                            agent_core::gate::StartMounts::Volumes(&[volume.as_str()]),
                        )
                        .await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = started {
                    state.restart_attempts += 1;
                    let delay_ms = (1000u64 << state.restart_attempts.min(6)).min(60_000);
                    state.next_restart_ms = now_ms + delay_ms;
                    failures.push(format!(
                        "{}: the container could not be started again: {error}",
                        record.workload_id
                    ));
                    continue;
                }
                state.restart_attempts = 0;
                // only a database that is still paused is started and recorded as running.
                if phase_now(path.state, &record.workload_id) != Some(WorkloadPhase::Fenced) {
                    continue;
                }
                record.phase = WorkloadPhase::Running;
                if let Err(error) = path.state.store_workload(&record) {
                    failures.push(format!("{}: not recorded: {error}", record.workload_id));
                    continue;
                }
                if let Err(error) = path.state.clear_gate_stop(&record.workload_id) {
                    failures.push(format!(
                        "{}: restart not recorded: {error}",
                        record.workload_id
                    ));
                    continue;
                }
                pass.restarted.push(record.workload_id.clone());
            }
            // a paused database whose container may still run (the Agent stopped between starting
            // the container and writing its phase, or the write failed). The stop is repeated on every
            // pass while this node is not the writer; the engine's stop is idempotent.
            (WorkloadPhase::Fenced, false) => {
                if phase_now(path.state, &record.workload_id) != Some(WorkloadPhase::Fenced) {
                    continue;
                }
                if let Some(container) = record.container_id.clone() {
                    if let Err(error) = engine.stop(&container).await {
                        failures.push(format!(
                            "{}: the paused container could not be stopped: {error}",
                            record.workload_id
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    if failures.is_empty() {
        Ok(pass)
    } else {
        Err(PgError::Refused(format!(
            "the write gate could not act on {} database(s): {}",
            failures.len(),
            failures.join("; ")
        )))
    }
}

/// The local-state record of a database: its workload id is the database key, never the id the
/// tenant chose; its volume is the one `provision` creates.
fn database_record(
    block: &DatabaseBlock,
    spec: &PgSpec,
    lease_id: &str,
    lease_end: i64,
    resource_hash: [u8; 32],
    tenant: &TenantAccount,
) -> WorkloadRecord {
    use sha2::{Digest, Sha256};
    // The local fingerprint of the block. It is not the chain's commitment, which is `resource_hash`.
    let mut h = Sha256::new();
    h.update(block.image.as_bytes());
    h.update(block.username.as_bytes());
    h.update(block.database.as_bytes());
    h.update(block.storage_bytes.to_be_bytes());
    h.update(block.memory_bytes.to_be_bytes());
    h.update(block.nano_cpus.to_be_bytes());
    h.update(block.pids_limit.to_be_bytes());
    h.update(&block.server_key);
    let mut block_fingerprint = [0u8; 32];
    block_fingerprint.copy_from_slice(&h.finalize());
    WorkloadRecord {
        workload_id: crate::database_secret_key(spec.workload_id),
        tenant: Some(tenant.account()),
        lease_id: lease_id.to_string(),
        image: block.image.clone(),
        spec_hash: block_fingerprint,
        container_id: None,
        vm_handle: None,
        tenant_network: false,
        tenant_key: None,
        volume_uuid: None,
        // The finalized lease's commitment, as a workload's verified deploy has it: the chain sweep
        // compares it with the lease. The figures are the block's own, rounded up.
        verified_deploy: Some(VerifiedDeploy {
            commitment: resource_hash,
            cpu_millicores: (block.nano_cpus.max(0) as u64).div_ceil(1_000_000) as u32,
            ram_mb: (block.memory_bytes.max(0) as u64).div_ceil(1 << 20),
            storage_gb: block.storage_bytes.div_ceil(1 << 30),
            network_mb_per_second: 0,
        }),
        chain: None,
        runtime: WorkloadRuntime::Container,
        phase: WorkloadPhase::Provisioning,
        egress_mbps: 0,
        rate_limited: false,
        lease_end: Some(lease_end),
        first_lease_end: None,
        gpu_devices: Vec::new(),
        volume_mounts: vec![VolumeMount {
            volume_name: spec.volume_name.clone(),
            mount_path: crate::DATA_DIR.into(),
            read_only: false,
        }],
        security_group_rules: None,
        security_groups_applied: false,
    }
}

/// after the setup run and the lock taken back, the record's phase, the finalized write fence (the
/// writer and the epoch the placement started from) are read again. A database ended meanwhile is not served.
fn recheck_under_lock(
    path: &DatabasePath<'_>,
    key: &str,
    observed: &Observation<String>,
) -> Result<(), PgError> {
    use agent_core::local_state::WorkloadPhase;
    let record = path
        .state
        .workload(key)
        .map_err(|error| PgError::Refused(format!("the database is not recorded: {error}")))?;
    if !matches!(
        record.phase,
        WorkloadPhase::Provisioning | WorkloadPhase::Starting
    ) {
        return Err(PgError::Refused(
            "the database was ended while its setup ran: nothing is served".into(),
        ));
    }
    let again = path.epochs.finalized()?;
    if again.writer != observed.writer || again.epoch != observed.epoch {
        return Err(PgError::Refused(
            "the write fence moved while the setup ran: nothing is served".into(),
        ));
    }
    Ok(())
}

/// The setup record of one database, in the Agent's local state.
struct CallerMarks<'a> {
    state: &'a agent_core::local_state::LocalState,
    workload: String,
    genesis: [u8; 32],
    lease: u64,
}

impl crate::SetupMarks for CallerMarks<'_> {
    fn begin(&self) -> Result<(), PgError> {
        self.state
            .note_setup_started(&self.workload, &self.genesis, self.lease)
            .map_err(|error| PgError::Refused(format!("the setup is not recorded: {error}")))
    }
    fn expected_marker(&self) -> Vec<u8> {
        crate::marker::expected_bytes(&self.genesis, self.lease)
    }
    fn complete(&self) -> Result<(), PgError> {
        self.state
            .note_setup_complete(&self.workload, &self.genesis, self.lease)
            .map_err(|error| PgError::Refused(format!("the setup is not completed: {error}")))
    }
}
