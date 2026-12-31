//! The database volumes that this Agent keeps with no owner: it ended the database without a tenant and without
//! a retention entry, noted the volume, and no sweep deletes it. An operator lists them, and ends them one at a
//! time by the exact name, typed twice. Nothing here runs on its own.
//!
//! Only the Agent's own note names such a volume. A database volume that Docker holds and that this state does
//! not know may belong to another Agent on this host, or to a customer whose record was lost: it is not touched.

use crate::PgError;
use agent_core::local_state::{
    database_volume_name, is_database_record_id, LocalState, LocalStateError, WorkloadPhase,
};
use agent_executor::{ContainerEngine, ExecutorError};

fn unread(error: LocalStateError) -> PgError {
    PgError::Refused(format!("the Agent's state cannot be read: {error}"))
}

/// The noted volumes that nothing else owns now, as (record id, volume name): no retention entry, and either
/// no record or the record of a database that has ended.
pub fn list_unowned(state: &LocalState) -> Result<Vec<(String, String)>, PgError> {
    let mut unowned = Vec::new();
    let retentions = state.volume_retentions().map_err(unread)?;
    for (id, name) in state.unowned_database_volumes().map_err(unread)? {
        if !is_database_record_id(&id)
            || name != database_volume_name(&id)
            || retentions.iter().any(|(kept, _)| *kept == id)
        {
            continue;
        }
        let ended = match state.workload(&id) {
            Ok(record) => matches!(
                record.phase,
                WorkloadPhase::Stopped
                    | WorkloadPhase::Failed
                    | WorkloadPhase::Lost
                    | WorkloadPhase::Retained
            ),
            Err(LocalStateError::WorkloadNotFound(_)) => true,
            Err(error) => return Err(unread(error)),
        };
        if ended {
            unowned.push((id, name));
        }
    }
    Ok(unowned)
}

/// Ends one unowned database volume: its data is overwritten, the volume is removed, and the Agent's note goes.
/// `typed` must be the volume's exact name. A volume that a container still uses, other than the stopped
/// database's own, is kept. A volume that is already gone only loses its note.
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
    let Some((id, _)) = list_unowned(state)?.into_iter().find(|(_, v)| v == name) else {
        return Err(PgError::Refused(
            "this is not one of this Agent's unowned database volumes: nothing is removed".into(),
        ));
    };
    match engine.volume_is_managed(name).await {
        Ok(true) => match engine.remove_volume_securely(name).await {
            Ok(()) | Err(ExecutorError::NotFound(_)) => {}
            Err(error) => return Err(error.into()),
        },
        Ok(false) => {
            return Err(PgError::Refused(
                "the volume does not carry the Agent's label: nothing is removed".into(),
            ))
        }
        Err(ExecutorError::NotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    // The volume is gone, so nothing may claim it later. The note goes last: a run that stops here is run again.
    let unwritten = |error: LocalStateError| {
        PgError::Refused(format!(
            "the volume is gone, but the Agent's state was not updated, run the command again: {error}"
        ))
    };
    state.release_database_groups_of(&id).map_err(unwritten)?;
    state.forget_container_created(&id).map_err(unwritten)?;
    state.forget_unowned_database_volume(&id).map_err(unwritten)
}
