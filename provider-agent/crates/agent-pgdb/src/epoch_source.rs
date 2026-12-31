//! The write gate's epoch source in production (ADR-076, ADR-044 Amendment 3).
//!
//! The gate's `EpochReader` is synchronous, but the chain read is async. The Agent's
//! timer reads the finalized epoch record (agent-chain `epoch_reader`) and stores the
//! result here; the gate reads the stored value. A missing or failed read is stored too,
//! so the gate sees "no answer" and refuses to write on it. The gate never reads the
//! chain itself.

use std::sync::Mutex;

use agent_core::epoch_fence::Observation;

use crate::caller::EpochReader;
use crate::PgError;

#[derive(Default)]
pub struct EpochSnapshot {
    latest: Mutex<Option<Result<Observation<String>, String>>>,
}

impl EpochSnapshot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a finalized read: the epoch, its writer as the gate formats accounts, and the
    /// height of the finalized block it was served at.
    pub fn record_finalized(&self, epoch: u32, writer: String, finalized_height: u64) {
        *self.latest.lock().expect("epoch snapshot") = Some(Ok(Observation {
            epoch,
            writer,
            finalized_height,
        }));
    }

    /// Stores a read that failed or found no record. The gate refuses to write on it.
    pub fn record_failed(&self, reason: String) {
        *self.latest.lock().expect("epoch snapshot") = Some(Err(reason));
    }
}

impl EpochReader for EpochSnapshot {
    fn finalized(&self) -> Result<Observation<String>, PgError> {
        match self.latest.lock().expect("epoch snapshot").as_ref() {
            Some(Ok(observed)) => Ok(observed.clone()),
            Some(Err(reason)) => Err(PgError::Refused(format!("the epoch is not read: {reason}"))),
            None => Err(PgError::Refused(
                "the epoch has not been read from the finalized chain yet".into(),
            )),
        }
    }
}

/// one epoch snapshot per database, keyed by its workload id. Each database's write fence reads
/// the epoch of its own resource, so one tenant's record never decides for another database.
#[derive(Default)]
pub struct EpochBoard {
    per_workload: Mutex<std::collections::HashMap<String, std::sync::Arc<EpochSnapshot>>>,
    /// The databases whose fence refused writes at its last look. It holds a database stopped even when the
    /// stop record on disk could not be written.
    refused: Mutex<std::collections::HashSet<String>>,
}

impl EpochBoard {
    pub fn new() -> Self {
        Self::default()
    }

    /// The snapshot of `workload_id`, created on first use.
    pub fn snapshot_for(&self, workload_id: &str) -> std::sync::Arc<EpochSnapshot> {
        self.per_workload
            .lock()
            .expect("epoch board")
            .entry(workload_id.to_string())
            .or_insert_with(|| std::sync::Arc::new(EpochSnapshot::new()))
            .clone()
    }

    /// The write fence says, under the operation lock, whether this database may write.
    pub fn note_fence(&self, workload_id: &str, allows_writes: bool) {
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        if allows_writes {
            refused.remove(workload_id);
        } else {
            refused.insert(workload_id.to_string());
        }
    }

    /// Whether the write fence refused writes at its last look.
    pub fn fence_refused(&self, workload_id: &str) -> bool {
        self.refused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(workload_id)
    }

    /// The finalized read the gate uses for `workload_id`. A database the board does not know has no read.
    pub fn finalized_for(&self, workload_id: &str) -> Result<Observation<String>, PgError> {
        let snapshot = self
            .per_workload
            .lock()
            .expect("epoch board")
            .get(workload_id)
            .cloned();
        match snapshot {
            Some(snapshot) => snapshot.finalized(),
            None => Err(PgError::Refused(
                "no finalized epoch has been read for this database".into(),
            )),
        }
    }
}

/// The epoch timer's pass (ADR-075 Amendment 2): for every database this Agent holds, reads the
/// finalized epoch record of its resource into that database's snapshot. The resource id is derived from
/// the chain's genesis and the database's group id. Returns how many databases were read.
pub async fn read_epochs_once<S>(
    storage: &S,
    genesis: &[u8; 32],
    board: &EpochBoard,
    state: &agent_core::local_state::LocalState,
) -> Result<usize, String>
where
    S: agent_chain::epoch_reader::FinalizedStorage + FinalizedHeight + ?Sized,
{
    let claims = state.database_group_claims().map_err(|e| e.to_string())?;
    let count = claims.len();
    for (tenant, group, workload_id) in claims {
        let resource = agent_chain::epoch_reader::database_resource_id(genesis, &group);
        let snapshot = board.snapshot_for(&workload_id);
        refresh_epoch(&snapshot, storage, &tenant, &resource).await;
    }
    Ok(count)
}

/// Admission refuses to create a database when no epoch source is configured (/DL-gate):
/// without the gate running, a database could start and keep writing after another writer took
/// over. Every admission calls this first.
pub fn require_epoch_source(source: Option<&EpochSnapshot>) -> Result<(), PgError> {
    match source {
        Some(_) => Ok(()),
        None => Err(PgError::Refused(
            "no epoch source is configured; a database is not admitted without the write gate"
                .into(),
        )),
    }
}

/// The finalized head's number, read from the same chain as the storage. Every `ChainVerifier` provides it.
#[async_trait::async_trait]
pub trait FinalizedHeight: Send + Sync {
    async fn finalized_number(&self) -> Result<u64, String>;
}

#[async_trait::async_trait]
impl<T: agent_chain::verifier::ChainVerifier + ?Sized> FinalizedHeight for T {
    async fn finalized_number(&self) -> Result<u64, String> {
        agent_chain::verifier::ChainVerifier::finalized_head(self)
            .await
            .map(|head| head.number)
            .map_err(|e| e.to_string())
    }
}

/// Reads the finalized epoch record of `(account, resource)` into `snapshot`.: the record and its
/// height come from one head. The head is read before and after the record; only when both are the same
/// block is the record stored with that height. Otherwise the read is stored as a failure, so the gate
/// refuses on it and the next pass retries. A missing record or a failed read is also stored as a failure.
pub async fn refresh_epoch<S>(
    snapshot: &EpochSnapshot,
    storage: &S,
    account: &[u8; 32],
    resource: &[u8; 32],
) where
    S: agent_chain::epoch_reader::FinalizedStorage + FinalizedHeight + ?Sized,
{
    let before = storage.finalized_number().await;
    let read = agent_chain::epoch_reader::read_epoch_entry(storage, account, resource).await;
    let after = storage.finalized_number().await;
    match (before, after) {
        (Ok(head), Ok(head_after)) if head == head_after => match read {
            Ok(Some(entry)) => snapshot.record_finalized(
                entry.epoch,
                format!("0x{}", hex_lower(&entry.writer)),
                head,
            ),
            Ok(None) => snapshot.record_failed("no epoch record for this resource".into()),
            Err(error) => snapshot.record_failed(error.to_string()),
        },
        _ => snapshot.record_failed(
            "the finalized head could not be read at one block; the next pass retries".into(),
        ),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the admission needs from the chain: finalized storage and the finalized head number.
pub trait EpochChain:
    agent_chain::epoch_reader::FinalizedStorage + FinalizedHeight + Send + Sync
{
}

impl<T> EpochChain for T where
    T: agent_chain::epoch_reader::FinalizedStorage + FinalizedHeight + Send + Sync + ?Sized
{
}

/// The Agent's chain verifier, read as the admission's chain: the same source the delivery reads.
pub struct VerifierChain(pub std::sync::Arc<dyn agent_chain::verifier::ChainVerifier>);

#[async_trait::async_trait]
impl agent_chain::epoch_reader::FinalizedStorage for VerifierChain {
    async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        agent_chain::verifier::ChainVerifier::read_storage_finalized(self.0.as_ref(), key)
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait::async_trait]
impl FinalizedHeight for VerifierChain {
    async fn finalized_number(&self) -> Result<u64, String> {
        agent_chain::verifier::ChainVerifier::finalized_head(self.0.as_ref())
            .await
            .map(|head| head.number)
            .map_err(|e| e.to_string())
    }
}

/// the last start attempt of a database has failed. Its record and its tenant record (the same
/// container) become Failed, so the heartbeat does not report a database that is down as running.
pub(crate) fn fail_after_last_attempt(
    state: &agent_core::local_state::LocalState,
    database_id: &str,
) -> Result<(), String> {
    use agent_core::local_state::WorkloadPhase;
    let database = state
        .workload(database_id)
        .map_err(|error| format!("the record is not read: {error}"))?;
    // A pause is the gate's, a stop is final: only a database that should be up is failed.
    if !matches!(
        database.phase,
        WorkloadPhase::Starting | WorkloadPhase::Running
    ) {
        return Ok(());
    }
    // the tenant's records first, the database's last: a crash between the two writes leaves the
    // database Starting or Running, so the next pass finishes it, and never a tenant record stuck Starting.
    let mut records = Vec::new();
    if let Some(container) = database.container_id.as_deref() {
        records.extend(
            state
                .workloads()
                .map_err(|error| error.to_string())?
                .into_iter()
                .filter(|r| {
                    !agent_core::local_state::is_database_record_id(&r.workload_id)
                        && r.container_id.as_deref() == Some(container)
                }),
        );
    }
    records.push(database.clone());
    // One function ends every database's retention. A database that was Starting or Running may have run,
    // so it gets the full retention: the end is written before any phase changes.
    let wall_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    state
        .end_database_retention(
            database_id,
            database.tenant,
            true,
            // Counted from the lease's end, as for a dispute: the lease still runs, and the first deadline
            // written is the one that stays.
            database
                .lease_end
                .map_or(wall_now, |end| end.max(wall_now))
                .saturating_add(agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS),
        )
        .map_err(|error| format!("the retention is not recorded: {error}"))?;
    for mut record in records {
        if matches!(
            record.phase,
            WorkloadPhase::Starting | WorkloadPhase::Running
        ) {
            record.phase = WorkloadPhase::Failed;
            state
                .store_workload(&record)
                .map_err(|error| format!("the failure is not recorded: {error}"))?;
        }
    }
    Ok(())
}

/// Whether the tenant record that names `container` still says Starting. Records that cannot be read
/// say no: a database that runs is left alone.
fn start_unfinished(state: &agent_core::local_state::LocalState, container: &str) -> bool {
    state.workloads().is_ok_and(|records| {
        records.iter().any(|r| {
            !agent_core::local_state::is_database_record_id(&r.workload_id)
                && r.container_id.as_deref() == Some(container)
                && r.phase == agent_core::local_state::WorkloadPhase::Starting
        })
    })
}

/// Attempts the start loop makes on one database before it leaves it alone.
pub const START_ATTEMPTS: u32 = 10;

/// The start loop's memory per database: failed attempts, and the earliest time of the next one.
/// (failed attempts, earliest time of the next one, when the database was first seen up in this run of attempts).
pub type StartMemory = std::collections::HashMap<String, (u32, u64, Option<u64>)>;

/// a database that has run this long without a fall has its count of attempts back at zero.
pub const UP_FOR_RESET_MS: u64 = 10 * 60 * 1000;

/// What one start pass did.
#[derive(Debug, Default)]
pub struct StartPass {
    pub started: Vec<String>,
    /// Each database that was not started, with the reason (empty id: the whole pass).
    pub refused: Vec<(String, String)>,
}

/// A start needs the lease live on the finalized chain and its end block still ahead of the
/// finalized head. Live is Active, or Created: the first start is what confirms the lease (ADR-058
/// Amendment 7), so a rule that waited for Active would never start a new database. A failed read,
/// no lease, or an ended lease refuses it.
pub fn lease_allows_start(
    read: Result<agent_core::layer_liveness::LeaseRead, String>,
) -> Result<(), String> {
    let read = read?;
    let (view, end) = read
        .lease
        .ok_or_else(|| "the lease is not on the finalized chain".to_string())?;
    if !matches!(
        view.state,
        agent_core::callerauth::LeaseViewState::Created
            | agent_core::callerauth::LeaseViewState::Active
    ) {
        return Err("the lease is not live on the finalized chain".to_string());
    }
    if u64::from(end) <= read.head {
        return Err(format!(
            "the lease ended at block {end}, and the finalized head is {}",
            read.head
        ));
    }
    Ok(())
}

/// The production database admission (ADR-075, Amendments 1 and 2). It creates a database through
/// `place` and removes it through `withdraw`. It refuses without an epoch source, and it creates
/// nothing while `enabled` is false: `place` refuses a block when the flag is off (ADR-058).
pub struct PgDatabaseAdmission {
    pub engine: std::sync::Arc<dyn agent_executor::ContainerEngine>,
    pub store: agent_executor::SecretStore,
    /// the chain the placement reads the record of this (tenant, group) from. A placement never
    /// uses a snapshot shared with other databases. `None` refuses every admission.
    pub chain: Option<std::sync::Arc<dyn EpochChain>>,
    /// The chain's genesis hash; the resource id of a group is derived from it.
    pub genesis: [u8; 32],
    /// the per-database epochs the gate pass reads.
    pub board: std::sync::Arc<EpochBoard>,
    /// the executor's operation lock, from `DockerExecutor::operation_lock`.
    pub operations: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub me: String,
    pub enabled: bool,
    pub container_bytes: i64,
    pub max_staleness_ms: u64,
    pub policy: std::sync::Arc<agent_executor::TenantNetworkPolicy>,
    pub state: std::sync::Arc<agent_core::local_state::LocalState>,
    pub max_workloads: usize,
    pub disk_capacity_bytes: i64,
    /// The finalized chain, for the start loop's lease check (its end block included). `None` means
    /// the loop starts nothing, and says so.
    pub lease_chain: Option<std::sync::Arc<dyn agent_chain::verifier::ChainVerifier>>,
}

impl PgDatabaseAdmission {
    /// The start loop (after an Agent restart, or a container that stopped on its own while its record
    /// still says running). A database is started only when: the write fence allows writes (: the
    /// gate's own state, read in the same cycle); the record still says running (a tenant's stop or a
    /// lease end wins); the container is down; the lease is Active on the finalized chain with its end
    /// block ahead of the finalized head; and the material is still in the mount.: the chain is read
    /// before the operation lock is taken, and a refusal waits a minute.: every start counts as an
    /// attempt, whether or not the container stays up; after `START_ATTEMPTS` the database is left alone.
    /// the clock and the record are read after the lock is taken.
    pub async fn start_pass(
        &self,
        memory: &mut StartMemory,
        gate: &crate::caller::GateMemory,
        started: std::time::Instant,
    ) -> StartPass {
        let mut pass = StartPass::default();
        let Some(chain) = self.lease_chain.clone() else {
            pass.refused.push((
                String::new(),
                "no finalized chain reader: the start loop starts nothing".to_string(),
            ));
            return pass;
        };
        let listed: Vec<String> = match self.state.workloads() {
            Ok(records) => records
                .into_iter()
                .filter(|r| agent_core::local_state::is_database_record_id(&r.workload_id))
                .map(|r| r.workload_id)
                .collect(),
            Err(error) => {
                pass.refused
                    .push((String::new(), format!("records not read: {error}")));
                return pass;
            }
        };
        for id in listed {
            // the chain is read outside the lock; a slow read holds no database.
            let Ok(record) = self.state.workload(&id) else {
                continue;
            };
            let lease_id = match record.lease_id.parse::<u64>() {
                Ok(lease_id) => lease_id,
                Err(_) => {
                    pass.refused
                        .push((id.clone(), "the lease id is not a number".to_string()));
                    continue;
                }
            };
            let read = agent_chain::callerauth_leases::read_finalized_lease_window(
                chain.as_ref(),
                lease_id,
            )
            .await
            .map_err(|error| format!("the lease could not be read: {error}"));
            let lease_ok = lease_allows_start(read);

            // the lock, then the clock and the record.
            let _operation = self.operations.lock().await;
            let now_ms = started.elapsed().as_millis() as u64;
            let Ok(record) = self.state.workload(&id) else {
                continue;
            };
            // what Docker says about the container is read before the count is used.
            let answer = match record.container_id.as_deref() {
                Some(container) => Some(self.engine.inspect(container).await),
                None => None,
            };
            let up = matches!(&answer, Some(Ok(observation)) if observation.running);
            let (mut attempts, mut next_ms, mut up_since) =
                memory.get(&id).copied().unwrap_or((0, 0, None));
            if up {
                // a database that has run for ten minutes without a fall starts counting afresh.
                let since = *up_since.get_or_insert(now_ms);
                if attempts > 0 && now_ms.saturating_sub(since) >= UP_FOR_RESET_MS {
                    attempts = 0;
                    next_ms = 0;
                }
            } else {
                up_since = None;
            }
            memory.insert(id.clone(), (attempts, next_ms, up_since));
            // A container that no longer exists cannot be started again: no attempt will ever be made.
            let gone = matches!(
                &answer,
                None | Some(Err(agent_executor::ExecutorError::NotFound(_)))
            );
            if attempts >= START_ATTEMPTS || gone {
                // at the limit, a database that is down or gone is Failed, so the heartbeat does not
                // report it running. One that answers and runs is left alone; no answer means look again.
                let down = match &answer {
                    None => true,
                    Some(Ok(observation)) => !observation.running,
                    Some(Err(agent_executor::ExecutorError::NotFound(_))) => true,
                    Some(Err(_)) => false,
                };
                if down && !self.state.is_from_another_chain(&record) {
                    if let Err(error) = fail_after_last_attempt(self.state.as_ref(), &id) {
                        pass.refused.push((id.clone(), error));
                    }
                }
                continue;
            }
            if now_ms < next_ms {
                continue;
            }
            // a database of another chain is not started until the operator confirms the change.
            if self.state.is_from_another_chain(&record) {
                pass.refused.push((
                    id.clone(),
                    "its lease is of another chain: not started until the operator confirms the change"
                        .to_string(),
                ));
                continue;
            }
            if !matches!(
                record.phase,
                agent_core::local_state::WorkloadPhase::Starting
                    | agent_core::local_state::WorkloadPhase::Running
            ) {
                continue;
            }
            let Some(container) = record.container_id.clone() else {
                continue;
            };
            // A container that runs while the TENANT record that names it is still Starting is a start the Agent
            // did not finish (a crash between the container's start and that record): the start is run again, so
            // the security-group step and the first-start confirmation are done (ADR-058 Amendment 7). The
            // database's own record cannot tell: it says Starting for as long as the database runs well.
            match self.engine.inspect(&container).await {
                Ok(observation)
                    if observation.running
                        && !start_unfinished(self.state.as_ref(), &container) =>
                {
                    continue
                }
                Ok(_) => {}
                Err(_) => continue,
            }
            // DP50 / A: the write fence's own record is read here, under the operation lock, right before the
            // start. A record that says the database must stay stopped starts nothing, and a record that
            // cannot be read starts nothing either. Only the fence clears the record.
            match self.state.gate_stopped_ids() {
                Ok(held) if !held.contains(&id) => {}
                Ok(_) => {
                    pass.refused.push((
                        id.clone(),
                        "the write fence holds it stopped: it is started only by the fence"
                            .to_string(),
                    ));
                    continue;
                }
                Err(error) => {
                    pass.refused.push((
                        id.clone(),
                        format!(
                            "the write fence record is not read, so nothing is started: {error}"
                        ),
                    ));
                    continue;
                }
            }
            // the write fence must allow writes now: at its last look, and by its copied state.
            if self.board.fence_refused(&id)
                || !crate::caller::gate_allows_writes(gate, &id, now_ms)
            {
                pass.refused.push((
                    id.clone(),
                    "the write fence does not allow writes yet".to_string(),
                ));
                continue;
            }
            if let Err(reason) = &lease_ok {
                // a refusal waits a minute before the next look.
                memory.insert(id.clone(), (attempts, now_ms + 60_000, up_since));
                pass.refused.push((id.clone(), reason.clone()));
                continue;
            }
            if let Err(error) = crate::rules::check_start_files(&self.store.dir_for(&id)) {
                pass.refused.push((
                    id.clone(),
                    format!("the material is gone from the mount, so nothing is started: {error}"),
                ));
                continue;
            }
            // The old end is cleared before the start. If it cannot be cleared, nothing is started: an entry
            // with no deadline keeps the volume, the safe side.
            if let Err(error) = self.state.clear_volume_end(&id) {
                pass.refused.push((
                    id.clone(),
                    format!("the old retention end could not be cleared, so nothing is started: {error}"),
                ));
                continue;
            }
            let volume = crate::caller::database_volume_name(&id);
            let outcome = match crate::prepare_start(
                self.engine.as_ref(),
                &self.store,
                &id,
                &container,
            )
            .await
            {
                Ok(proof) => {
                    crate::start_checked(
                        self.engine.as_ref(),
                        proof,
                        agent_core::gate::StartMounts::Volumes(&[volume.as_str()]),
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            // every start is an attempt, and the next one waits longer.
            let attempts = attempts + 1;
            let delay_ms = (1000u64 << attempts.min(6)).min(60_000);
            memory.insert(id.clone(), (attempts, now_ms + delay_ms, None));
            // A tenant's stop or a lease end during the start wins: the container is taken down again.
            let still_wanted = self
                .state
                .workload(&id)
                .map(|r| {
                    matches!(
                        r.phase,
                        agent_core::local_state::WorkloadPhase::Starting
                            | agent_core::local_state::WorkloadPhase::Running
                    )
                })
                .unwrap_or(false);
            match outcome {
                Ok(()) if !still_wanted => {
                    let _ = self.engine.stop(&container).await;
                }
                Ok(()) => pass.started.push(id),
                Err(error) => pass
                    .refused
                    .push((id, format!("the start failed ({attempts}): {error}"))),
            }
        }
        pass
    }

    /// one write-gate pass over every database: stops a database whose fence refuses writes,
    /// and starts again one the fence allows. The gate reads each database's epoch from the
    /// shared board, the one the epoch timer fills, so `epochs` is not used here.
    pub async fn gate_pass(
        &self,
        memory: &mut crate::caller::GateMemory,
        clock: &(dyn Fn() -> u64 + Sync),
    ) -> Result<crate::caller::GatePass, crate::PgError> {
        let unused = EpochSnapshot::new();
        let path = self.path(&unused);
        crate::caller::recheck_write_gate_with_clock(
            self.engine.as_ref(),
            &self.store,
            &path,
            clock,
            memory,
        )
        .await
    }

    fn path<'a>(&'a self, epochs: &'a EpochSnapshot) -> crate::caller::DatabasePath<'a> {
        crate::caller::DatabasePath {
            genesis: self.genesis,
            me: self.me.clone(),
            enabled: self.enabled,
            container_bytes: self.container_bytes,
            max_staleness_ms: self.max_staleness_ms,
            wall_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            epochs,
            board: Some(self.board.as_ref()),
            operations: Some(self.operations.as_ref()),
            policy: self.policy.as_ref(),
            state: self.state.as_ref(),
            max_workloads: self.max_workloads,
            disk_capacity_bytes: self.disk_capacity_bytes,
        }
    }
}

#[async_trait::async_trait]
impl agent_api::specdelivery::DatabaseAdmission for PgDatabaseAdmission {
    fn serves_held(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> bool {
        // The group's record names one holder. It serves this lease only when that record is for this
        // lease, has its container, and is not withdrawn. An unfinished setup is not served here: it
        // goes to the placement's recovery, which is not run with the switch off.
        let Ok(group) = agent_chain::epoch_reader::check_group_id(&block.group_id) else {
            return false;
        };
        let Ok(Some(holder)) = self
            .state
            .database_group_holder(&lease.tenant.account(), &group)
        else {
            return false;
        };
        match self.state.workload(&holder) {
            Ok(record) => {
                record.lease_id == lease.lease_id
                    && record.phase != agent_core::local_state::WorkloadPhase::Stopped
                    && record.container_id.is_some()
            }
            Err(_) => false,
        }
    }

    async fn admit(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        secrets: &[agent_api::proto::SecretFile],
    ) -> Result<agent_api::specdelivery::AdmittedDatabase, String> {
        let Some(chain) = self.chain.as_ref() else {
            return Err(require_epoch_source(None)
                .map_err(|e| e.to_string())
                .unwrap_err());
        };
        // this group's own record, read now; nothing else's.
        let group = agent_chain::epoch_reader::check_group_id(&block.group_id)
            .map_err(|reason| format!("the database group id: {reason}"))?;
        let resource = agent_chain::epoch_reader::database_resource_id(&self.genesis, &group);
        let own = EpochSnapshot::new();
        refresh_epoch(&own, chain.as_ref(), &lease.tenant.account(), &resource).await;
        // the fence reads a monotonic clock; wall time is only for dates (see `path`).
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let now_ms = START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64;
        let path = self.path(&own);
        match crate::caller::place_with_material(
            self.engine.as_ref(),
            &self.store,
            &path,
            Some(block),
            &lease.lease_id,
            Some(&lease.workload_id),
            lease.lease_end_unix,
            lease.lease_active,
            lease.resource_hash,
            lease.tenant,
            now_ms,
            secrets,
        )
        .await
        {
            // Created by this call, or served again from the volume it had: only the first is undone on a failure.
            Ok(Some((instance, _))) => Ok(agent_api::specdelivery::AdmittedDatabase {
                created_here: !instance.recovered,
                container_id: instance.container_id,
            }),
            // Nothing to place: the block is absent (not reached from a database spec).
            Ok(None) => Err("the database block placed nothing".to_string()),
            // the same spec for the same lease was placed by an earlier delivery; its
            // managed container is the one that record names.
            Err(crate::PgError::AlreadyPlaced) => {
                let group = agent_chain::epoch_reader::check_group_id(&block.group_id)
                    .map_err(|reason| format!("the database group id: {reason}"))?;
                let holder = self
                    .state
                    .database_group_holder(&lease.tenant.account(), &group)
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| "the earlier database is not recorded".to_string())?;
                let container_id = self
                    .state
                    .workload(&holder)
                    .map_err(|error| error.to_string())?
                    .container_id
                    .ok_or_else(|| "the earlier database has no container".to_string())?;
                Ok(agent_api::specdelivery::AdmittedDatabase {
                    created_here: false,
                    container_id,
                })
            }
            Err(error) => Err(error.to_string()),
        }
    }

    async fn withdraw(
        &self,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> Result<(), String> {
        let none = EpochSnapshot::new();
        let path = self.path(&none);
        crate::caller::withdraw(
            self.engine.as_ref(),
            &self.store,
            &path,
            &lease.tenant,
            &lease.lease_id,
        )
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod gate_wiring_tests {
    use super::FinalizedHeight;
    use super::*;
    use agent_chain::epoch_reader::{epochs_storage_key, FinalizedStorage};
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct Mem {
        map: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        fail: bool,
    }

    #[async_trait]
    impl FinalizedStorage for Mem {
        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
            if self.fail {
                return Err("node down".into());
            }
            Ok(self.map.lock().unwrap().get(key).cloned())
        }
    }

    fn record(epoch: u32, writer: [u8; 32]) -> Vec<u8> {
        let mut out = epoch.to_le_bytes().to_vec();
        out.extend_from_slice(&writer);
        out.extend_from_slice(&[9u8; 32]);
        out.extend_from_slice(&5u64.to_le_bytes());
        out
    }

    #[async_trait]
    impl FinalizedHeight for Mem {
        async fn finalized_number(&self) -> Result<u64, String> {
            if self.fail {
                return Err("node down".into());
            }
            Ok(12)
        }
    }

    /// two databases of two tenants read their own epochs; one tenant's record does not decide for the other.
    #[tokio::test]
    async fn each_database_reads_its_own_resource_epoch() {
        let dir = std::env::temp_dir().join(format!("pgdb-epochs-{}", uuid::Uuid::new_v4()));
        let state = agent_core::local_state::LocalState::open(&dir).expect("state");
        let genesis = [0x44u8; 32];
        let (ta, ga) = ([1u8; 32], [0x10u8; 32]);
        let (tb, gb) = ([2u8; 32], [0x20u8; 32]);
        assert!(state.claim_database_group(&ta, &ga, "w1").expect("claim"));
        assert!(state.claim_database_group(&tb, &gb, "w2").expect("claim"));
        let ra = agent_chain::epoch_reader::database_resource_id(&genesis, &ga);
        let rb = agent_chain::epoch_reader::database_resource_id(&genesis, &gb);
        let mem = Mem {
            map: Mutex::new(HashMap::from([
                (epochs_storage_key(&ta, &ra), record(1, [3u8; 32])),
                (epochs_storage_key(&tb, &rb), record(5, [4u8; 32])),
            ])),
            fail: false,
        };
        let board = EpochBoard::new();
        assert_eq!(
            read_epochs_once(&mem, &genesis, &board, &state)
                .await
                .expect("pass"),
            2
        );
        assert_eq!(board.finalized_for("w1").expect("w1").epoch, 1);
        assert_eq!(board.finalized_for("w2").expect("w2").epoch, 5);
        assert!(
            board.finalized_for("w3").is_err(),
            "an unknown database has no read"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn refresh_stores_the_finalized_writer_and_a_failure_stores_a_refusal() {
        let account = [1u8; 32];
        let resource = [2u8; 32];
        let snap = EpochSnapshot::new();
        let mem = Mem {
            map: Mutex::new(HashMap::from([(
                epochs_storage_key(&account, &resource),
                record(4, [3u8; 32]),
            )])),
            fail: false,
        };
        refresh_epoch(&snap, &mem, &account, &resource).await;
        let o = snap.finalized().expect("stored");
        assert_eq!((o.epoch, o.finalized_height), (4, 12));
        assert_eq!(o.writer, format!("0x{}", "03".repeat(32)));
        let down = Mem {
            map: Mutex::new(HashMap::new()),
            fail: true,
        };
        refresh_epoch(&snap, &down, &account, &resource).await;
        assert!(snap.finalized().is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_read_yet_is_a_refusal_not_a_writer() {
        let s = EpochSnapshot::new();
        assert!(s.finalized().is_err());
    }

    #[test]
    fn a_stored_finalized_read_is_what_the_gate_sees() {
        let s = EpochSnapshot::new();
        s.record_finalized(4, "agent-a".into(), 12);
        let o = s.finalized().expect("read");
        assert_eq!(
            (o.epoch, o.writer.as_str(), o.finalized_height),
            (4, "agent-a", 12)
        );
    }

    #[test]
    fn a_failed_read_overwrites_an_earlier_good_one() {
        let s = EpochSnapshot::new();
        s.record_finalized(4, "agent-a".into(), 12);
        s.record_failed("node down".into());
        assert!(s.finalized().is_err());
    }

    #[test]
    fn admission_without_a_source_is_refused() {
        assert!(require_epoch_source(None).is_err());
        let s = EpochSnapshot::new();
        assert!(require_epoch_source(Some(&s)).is_ok());
    }
}

/// The switch of the managed database path (ADR-058): off unless the Agent is started with
/// `OPENINFRA_AGENT_MANAGED_DATABASES=1`. Off, nothing is read, placed or gated.
pub const MANAGED_DATABASES_ENV: &str = "OPENINFRA_AGENT_MANAGED_DATABASES";

/// Reads the switch from its value; anything but `1` or `true` is off.
pub fn managed_databases_switch(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("1") | Some("true"))
}

/// The things the managed database path relies on (ADR-058). With the switch on, the Agent refuses
/// to start unless every one is there, and names what is missing. Returns the missing names, empty when
/// all are present.
pub fn missing_database_prerequisites(
    chain_reader: bool,
    secret_folder: bool,
    disk_quota: bool,
    isolation_watcher: bool,
) -> Vec<&'static str> {
    [
        (chain_reader, "the chain reader"),
        (secret_folder, "the secret folder"),
        (disk_quota, "the disk quota"),
        (isolation_watcher, "the isolation watcher"),
    ]
    .into_iter()
    .filter(|(present, _)| !present)
    .map(|(_, name)| name)
    .collect()
}

/// ADR-058: the open or closed state of new managed databases, from the prerequisites checked at
/// start and again at each pass. Closed while anything is missing; it opens by itself once all are back.
pub struct PrerequisiteGate {
    missing: std::sync::Mutex<Vec<&'static str>>,
}

/// A change of the gate's state at one check.
#[derive(Debug, PartialEq, Eq)]
pub enum GateChange {
    /// Closed, with what is missing now.
    Closed(Vec<&'static str>),
    /// Open again: nothing is missing.
    Opened,
}

impl PrerequisiteGate {
    pub fn new(missing: Vec<&'static str>) -> Self {
        Self {
            missing: std::sync::Mutex::new(missing),
        }
    }

    /// Whether new databases are accepted now.
    pub fn open(&self) -> bool {
        self.missing().is_empty()
    }

    /// What is missing as of the last check.
    pub fn missing(&self) -> Vec<&'static str> {
        self.missing.lock().map(|m| m.clone()).unwrap_or_default()
    }

    /// Records a new check and reports a change of state, if there was one.
    pub fn update(&self, missing: Vec<&'static str>) -> Option<GateChange> {
        let mut current = self.missing.lock().ok()?;
        let was_open = current.is_empty();
        let change = match (was_open, missing.is_empty()) {
            (true, false) => Some(GateChange::Closed(missing.clone())),
            (false, true) => Some(GateChange::Opened),
            _ => None,
        };
        *current = missing;
        change
    }
}

/// Wraps the admission of new databases so that the gate decides whether any new one is accepted.
/// Everything else (admit of a held database, withdraw, erase) is the inner admission's own.
pub struct GatedAdmission {
    pub inner: std::sync::Arc<dyn agent_api::specdelivery::DatabaseAdmission>,
    pub gate: std::sync::Arc<PrerequisiteGate>,
}

#[async_trait::async_trait]
impl agent_api::specdelivery::DatabaseAdmission for GatedAdmission {
    async fn admit(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        secrets: &[agent_api::proto::SecretFile],
    ) -> Result<agent_api::specdelivery::AdmittedDatabase, String> {
        self.inner.admit(block, lease, secrets).await
    }

    async fn withdraw(
        &self,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> Result<(), String> {
        self.inner.withdraw(lease).await
    }

    fn accepting_new(&self) -> bool {
        self.gate.open()
    }

    fn serves_held(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> bool {
        self.inner.serves_held(block, lease)
    }
}

/// DP126: the admission of new databases, held until the managed database path has started. Until then
/// nothing is admitted and nothing is maintained; the Agent keeps trying to start the path, so it starts by
/// itself when the chain and Docker answer, without a restart.
#[derive(Default)]
pub struct DeferredAdmission {
    inner:
        std::sync::RwLock<Option<std::sync::Arc<dyn agent_api::specdelivery::DatabaseAdmission>>>,
}

impl DeferredAdmission {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts the path: from now on new databases and the maintenance of the held ones go to `inner`.
    pub fn set(&self, inner: std::sync::Arc<dyn agent_api::specdelivery::DatabaseAdmission>) {
        if let Ok(mut slot) = self.inner.write() {
            *slot = Some(inner);
        }
    }

    /// Whether the path has started.
    pub fn started(&self) -> bool {
        self.current().is_some()
    }

    fn current(&self) -> Option<std::sync::Arc<dyn agent_api::specdelivery::DatabaseAdmission>> {
        self.inner.read().ok().and_then(|slot| slot.clone())
    }
}

#[async_trait::async_trait]
impl agent_api::specdelivery::DatabaseAdmission for DeferredAdmission {
    async fn admit(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        secrets: &[agent_api::proto::SecretFile],
    ) -> Result<agent_api::specdelivery::AdmittedDatabase, String> {
        match self.current() {
            Some(inner) => inner.admit(block, lease, secrets).await,
            None => {
                Err("the managed database path has not started yet: nothing was created".into())
            }
        }
    }

    async fn withdraw(
        &self,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> Result<(), String> {
        match self.current() {
            Some(inner) => inner.withdraw(lease).await,
            None => {
                Err("the managed database path has not started yet: nothing is withdrawn".into())
            }
        }
    }

    fn accepting_new(&self) -> bool {
        self.current().is_some_and(|inner| inner.accepting_new())
    }

    fn serves_held(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> bool {
        self.current()
            .is_some_and(|inner| inner.serves_held(block, lease))
    }

    fn closed_reason(&self) -> String {
        match self.current() {
            Some(inner) => inner.closed_reason(),
            None => "the managed database path has not started yet: nothing was created".into(),
        }
    }
}

/// The refusal of a new database while the switch is off (ADR-058).
pub const SWITCH_OFF_REFUSAL: &str =
    "managed databases are off on this Agent (ADR-058): no new database is admitted, so nothing was created";

/// ADR-058, switch off: the admission stays attached while a database is held, so that the held
/// lease's delivery is served from its record. It takes no new database: the check is made here too,
/// before anything is placed, so a new one is refused even if a caller skips the decision.
pub struct SwitchOffAdmission {
    pub inner: std::sync::Arc<dyn agent_api::specdelivery::DatabaseAdmission>,
}

#[async_trait::async_trait]
impl agent_api::specdelivery::DatabaseAdmission for SwitchOffAdmission {
    async fn admit(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        secrets: &[agent_api::proto::SecretFile],
    ) -> Result<agent_api::specdelivery::AdmittedDatabase, String> {
        if !self.inner.serves_held(block, lease) {
            return Err(SWITCH_OFF_REFUSAL.into());
        }
        self.inner.admit(block, lease, secrets).await
    }

    async fn withdraw(
        &self,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> Result<(), String> {
        self.inner.withdraw(lease).await
    }

    fn accepting_new(&self) -> bool {
        false
    }

    fn serves_held(
        &self,
        block: &agent_api::proto::DatabaseBlock,
        lease: &agent_api::specdelivery::VerifiedDatabaseLease,
    ) -> bool {
        self.inner.serves_held(block, lease)
    }

    fn closed_reason(&self) -> String {
        SWITCH_OFF_REFUSAL.into()
    }
}

/// ADR-058: whether the database maintenance runs (the epoch timer, the start loop, the fence and
/// the erase of databases already held). It runs with the switch on, and also with it off while a
/// database is still held: off means no new ones, never abandoned data.
pub fn database_maintenance_runs(switch: bool, held_databases: bool) -> bool {
    switch || held_databases
}

#[cfg(test)]
mod prerequisite_tests {
    use super::missing_database_prerequisites;

    use super::{database_maintenance_runs, GateChange, GatedAdmission, PrerequisiteGate};
    use agent_api::specdelivery::DatabaseAdmission;

    #[test]
    fn dp_switch_closed_at_start_when_a_prerequisite_is_missing() {
        let gate = std::sync::Arc::new(PrerequisiteGate::new(vec!["the secret folder"]));
        assert!(!gate.open());
        assert_eq!(gate.missing(), vec!["the secret folder"]);
    }

    #[test]
    fn dp_switch_opens_by_itself_when_the_prerequisite_is_back() {
        let gate = PrerequisiteGate::new(vec!["the disk quota"]);
        assert_eq!(
            gate.update(Vec::new()),
            Some(GateChange::Opened),
            "the gate opens at the next check"
        );
        assert!(gate.open());
        assert_eq!(
            gate.update(Vec::new()),
            None,
            "no change while it stays open"
        );
        assert_eq!(
            gate.update(vec!["the chain reader"]),
            Some(GateChange::Closed(vec!["the chain reader"]))
        );
    }

    #[test]
    fn dp_switch_off_keeps_maintaining_a_held_database() {
        assert!(!database_maintenance_runs(false, false));
        assert!(
            database_maintenance_runs(false, true),
            "a held database keeps its maintenance"
        );
        assert!(database_maintenance_runs(true, false));
    }

    struct Accepts;

    #[async_trait::async_trait]
    impl DatabaseAdmission for Accepts {
        async fn admit(
            &self,
            _block: &agent_api::proto::DatabaseBlock,
            _lease: &agent_api::specdelivery::VerifiedDatabaseLease,
            _secrets: &[agent_api::proto::SecretFile],
        ) -> Result<agent_api::specdelivery::AdmittedDatabase, String> {
            Err("not used by this test".into())
        }
        async fn withdraw(
            &self,
            _lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        ) -> Result<(), String> {
            Ok(())
        }
        fn serves_held(
            &self,
            _block: &agent_api::proto::DatabaseBlock,
            _lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        ) -> bool {
            false
        }
    }

    #[test]
    fn dp_switch_gate_refuses_new_databases_only_while_closed() {
        let gate = std::sync::Arc::new(PrerequisiteGate::new(vec!["the isolation watcher"]));
        let wrapped = GatedAdmission {
            inner: std::sync::Arc::new(Accepts),
            gate: std::sync::Arc::clone(&gate),
        };
        assert!(!wrapped.accepting_new());
        gate.update(Vec::new());
        assert!(wrapped.accepting_new());
    }

    struct AcceptsNew;

    #[async_trait::async_trait]
    impl agent_api::specdelivery::DatabaseAdmission for AcceptsNew {
        async fn admit(
            &self,
            _block: &agent_api::proto::DatabaseBlock,
            _lease: &agent_api::specdelivery::VerifiedDatabaseLease,
            _secrets: &[agent_api::proto::SecretFile],
        ) -> Result<agent_api::specdelivery::AdmittedDatabase, String> {
            Err("not used by this test".into())
        }
        async fn withdraw(
            &self,
            _lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        ) -> Result<(), String> {
            Ok(())
        }
        fn serves_held(
            &self,
            _block: &agent_api::proto::DatabaseBlock,
            _lease: &agent_api::specdelivery::VerifiedDatabaseLease,
        ) -> bool {
            false
        }
    }

    #[test]
    fn dp126_a_path_that_has_not_started_admits_nothing_and_starts_when_set() {
        use agent_api::specdelivery::DatabaseAdmission;
        let deferred = super::DeferredAdmission::new();
        assert!(!deferred.started());
        assert!(
            !deferred.accepting_new(),
            "nothing is accepted before the path starts"
        );
        deferred.set(std::sync::Arc::new(AcceptsNew));
        assert!(deferred.started());
        assert!(
            deferred.accepting_new(),
            "new databases open once the path has started"
        );
    }

    #[test]
    fn dp_switch_names_every_missing_prerequisite() {
        assert!(missing_database_prerequisites(true, true, true, true).is_empty());
        assert_eq!(
            missing_database_prerequisites(true, false, true, false),
            vec!["the secret folder", "the isolation watcher"]
        );
        assert_eq!(
            missing_database_prerequisites(false, true, false, true),
            vec!["the chain reader", "the disk quota"]
        );
    }
}

/// The chain's genesis hash, asked until the chain answers. The light client answers only once it is synced,
/// which is after the Agent's start: without the retry no epoch would ever be read, and the write fence
/// would keep every database stopped.
pub async fn genesis_when_ready<F, R, E>(mut read: F, period: std::time::Duration) -> [u8; 32]
where
    F: FnMut() -> R,
    R: std::future::Future<Output = Result<[u8; 32], E>>,
    E: std::fmt::Display,
{
    let mut told = false;
    loop {
        match read().await {
            Ok(genesis) => return genesis,
            Err(error) if !told => {
                told = true;
                tracing::warn!(%error, "the managed database epoch timer waits for the chain's genesis hash");
            }
            Err(_) => {}
        }
        tokio::time::sleep(period).await;
    }
}

/// The epoch timer (ADR-075 Amendment 2). Behind the switch: with the switch off it is never
/// started, and the function returns `None` without reading anything. With it on, it reads every held
/// database's epoch once per `period`; a failed pass is logged and the next pass retries.
pub fn start_epoch_timer<S>(
    switch: bool,
    storage: std::sync::Arc<S>,
    genesis: [u8; 32],
    board: std::sync::Arc<EpochBoard>,
    state: std::sync::Arc<agent_core::local_state::LocalState>,
    period: std::time::Duration,
) -> Option<tokio::task::JoinHandle<()>>
where
    S: agent_chain::epoch_reader::FinalizedStorage
        + FinalizedHeight
        + Send
        + Sync
        + 'static
        + ?Sized,
{
    if !switch {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        loop {
            ticker.tick().await;
            if let Err(error) = read_epochs_once(storage.as_ref(), &genesis, &board, &state).await {
                tracing::warn!(%error, "the epoch read pass failed; the next pass retries");
            }
        }
    }))
}

#[cfg(test)]
mod timer_switch_tests {
    use super::*;
    use agent_chain::epoch_reader::FinalizedStorage;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counting {
        reads: AtomicUsize,
    }

    #[async_trait]
    impl FinalizedStorage for Counting {
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, String> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }

    #[async_trait]
    impl FinalizedHeight for Counting {
        async fn finalized_number(&self) -> Result<u64, String> {
            Ok(1)
        }
    }

    #[test]
    fn the_switch_is_off_unless_it_says_one_or_true() {
        assert!(!managed_databases_switch(None));
        assert!(!managed_databases_switch(Some("")));
        assert!(!managed_databases_switch(Some("0")));
        assert!(!managed_databases_switch(Some("yes")));
        assert!(managed_databases_switch(Some("1")));
        assert!(managed_databases_switch(Some(" true ")));
    }

    /// With the switch off the timer never starts: no task, and no read of the chain.
    #[tokio::test]
    async fn the_timer_does_not_start_when_the_switch_is_off() {
        let dir = std::env::temp_dir().join(format!("pgdb-timer-{}", uuid::Uuid::new_v4()));
        let state =
            std::sync::Arc::new(agent_core::local_state::LocalState::open(&dir).expect("state"));
        let storage = std::sync::Arc::new(Counting {
            reads: AtomicUsize::new(0),
        });
        let board = std::sync::Arc::new(EpochBoard::new());
        let handle = start_epoch_timer(
            false,
            storage.clone(),
            [0u8; 32],
            board,
            state,
            std::time::Duration::from_millis(5),
        );
        assert!(handle.is_none());
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert_eq!(
            storage.reads.load(Ordering::SeqCst),
            0,
            "nothing is read while off"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod start_loop_tests {
    use super::lease_allows_start;
    use agent_core::callerauth::{LeaseView, LeaseViewState};
    use agent_core::layer_liveness::LeaseRead;

    fn read(state: LeaseViewState, end: u32, head: u64) -> Result<LeaseRead, String> {
        Ok(LeaseRead {
            head,
            lease: Some((LeaseView::new([1; 32], [2; 32], state), end)),
        })
    }

    /// start loop: only a live lease whose end block is still ahead starts a database. Created is live:
    /// the first start is what makes the lease Active.
    #[test]
    fn a_live_lease_ahead_of_the_head_starts_and_nothing_else_does() {
        assert!(lease_allows_start(read(LeaseViewState::Active, 500, 100)).is_ok());
        assert!(lease_allows_start(read(LeaseViewState::Created, 500, 100)).is_ok());
        assert!(lease_allows_start(read(LeaseViewState::Created, 100, 100)).is_err());
        assert!(lease_allows_start(read(LeaseViewState::Ended, 500, 100)).is_err());
        // The end block is reached: the lease is over even if the state still says Active.
        assert!(lease_allows_start(read(LeaseViewState::Active, 100, 100)).is_err());
        assert!(lease_allows_start(read(LeaseViewState::Active, 99, 100)).is_err());
        assert!(lease_allows_start(Ok(LeaseRead {
            head: 100,
            lease: None
        }))
        .is_err());
        // A failed read starts nothing.
        assert!(lease_allows_start(Err("chain down".into())).is_err());
    }
}
