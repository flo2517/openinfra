//! DP91: a database volume that no local record and no retention entry names is listed, and ended one at a
//! time by its exact name, after the name is typed again. Nothing here runs on its own.

use crate::PgError;
use agent_core::local_state::{database_volume_name, is_database_record_id, LocalState};
use agent_executor::ContainerEngine;
use std::collections::HashSet;

/// The prefix every database volume carries (its name is `database_volume_name` of the record id).
pub const DATABASE_VOLUME_PREFIX: &str = "openinfra-pgdata-";

/// The kept database volumes that nothing on this Agent names: no database record (in any phase) and no
/// retention entry maps to them. Such a volume is not counted anywhere, so it is listed for an operator.
pub fn unowned_in(kept: &[String], state: &LocalState) -> Result<Vec<String>, PgError> {
    let records = state
        .workloads()
        .map_err(|error| PgError::Refused(format!("the records cannot be read: {error}")))?;
    let retentions = state.volume_retentions().map_err(|error| {
        PgError::Refused(format!("the retention entries cannot be read: {error}"))
    })?;
    let mut owned: HashSet<String> = HashSet::new();
    for record in records
        .iter()
        .filter(|r| is_database_record_id(&r.workload_id))
    {
        owned.insert(database_volume_name(&record.workload_id));
    }
    for (id, _) in &retentions {
        owned.insert(database_volume_name(id));
    }
    Ok(kept
        .iter()
        .filter(|name| name.starts_with(DATABASE_VOLUME_PREFIX) && !owned.contains(*name))
        .cloned()
        .collect())
}

/// The unowned database volumes on this host now.
pub async fn list_unowned(
    engine: &dyn ContainerEngine,
    state: &LocalState,
) -> Result<Vec<String>, PgError> {
    let kept = engine
        .kept_volumes()
        .await
        .map_err(|error| PgError::Refused(format!("Docker does not list the volumes: {error}")))?;
    unowned_in(&kept, state)
}

/// Ends one unowned database volume, securely. `typed` must be the volume's exact name, and the volume must
/// still be unowned when this runs. Anything else removes nothing.
pub async fn end_unowned(
    engine: &dyn ContainerEngine,
    state: &LocalState,
    name: &str,
    typed: &str,
) -> Result<(), PgError> {
    if typed != name {
        return Err(PgError::Refused(
            "the typed name is not the volume's name: nothing is removed".into(),
        ));
    }
    if !list_unowned(engine, state).await?.iter().any(|v| v == name) {
        return Err(PgError::Refused(
            "the volume is not an unowned database volume now: nothing is removed".into(),
        ));
    }
    engine
        .remove_volume_securely(name)
        .await
        .map_err(|error| PgError::Refused(format!("the volume is not removed: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::local_state::{WorkloadPhase, WorkloadRecord};

    fn record(workload_id: &str) -> WorkloadRecord {
        WorkloadRecord {
            chain: None,
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: "1".to_string(),
            image: "example:tag".to_string(),
            spec_hash: [1; 32],
            container_id: None,
            vm_handle: None,
            runtime: Default::default(),
            phase: WorkloadPhase::Stopped,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: None,
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
        }
    }

    #[test]
    fn a_volume_no_record_names_is_listed_and_an_owned_one_is_not() {
        let dir = std::env::temp_dir().join(format!("pgdb-vol-{}", uuid::Uuid::new_v4()));
        let state = LocalState::open(&dir).unwrap();
        let owned_id = "pgdb-6f1d2c3e-0000-4000-8000-0000000000aa";
        let free_id = "pgdb-6f1d2c3e-0000-4000-8000-0000000000bb";
        state.reserve_workload(&record(owned_id), 4).unwrap();
        let kept = vec![
            database_volume_name(owned_id),
            database_volume_name(free_id),
            "openinfra-volume-other".to_string(),
        ];
        assert_eq!(
            unowned_in(&kept, &state).unwrap(),
            vec![database_volume_name(free_id)]
        );
    }

    #[test]
    fn a_volume_with_a_retention_entry_is_not_listed() {
        let dir = std::env::temp_dir().join(format!("pgdb-vol-{}", uuid::Uuid::new_v4()));
        let state = LocalState::open(&dir).unwrap();
        let id = "pgdb-6f1d2c3e-0000-4000-8000-0000000000cc";
        let kept = vec![database_volume_name(id)];
        assert_eq!(unowned_in(&kept, &state).unwrap(), kept);
        state
            .begin_volume_retention(
                id,
                &agent_core::local_state::VolumeRetention {
                    tenant: [7; 32],
                    volume_name: database_volume_name(id),
                    retained_until: Some(1),
                    volume_bytes: 1,
                    chain_period_secs: 0,
                    chain_until: None,
                },
            )
            .unwrap();
        assert!(unowned_in(&kept, &state).unwrap().is_empty());
    }
}
