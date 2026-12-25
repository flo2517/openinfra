//! at the Agent's start: the setup containers a crashed Agent left behind.

use crate::PgError;
use agent_core::local_state::LocalState;
use agent_executor::{ContainerEngine, ExecutorError};

/// How often a stopped setup container is looked at before it counts as still running.
const CONFIRM_TRIES: u32 = 30;

/// The names of the containers an unfinished setup can leave: the setup, its diagnostic listing and the
/// two marker helpers. The longer marker name comes first.
const SETUP_SIDE_NAMES: [&str; 4] = [
    "openinfra-pgsetup-",
    "openinfra-pgdiag-",
    "openinfra-pgmarker-check-",
    "openinfra-pgmarker-",
];

/// Removes the setup containers of unfinished setups that this Agent has records for. A container goes only when
/// its name and its workload label tie it to a database whose setup record is not complete, and only once it is
/// confirmed stopped. A serving container, a complete database and every volume are left alone. A container that
/// stays running is kept, and the call refuses.
pub async fn clear_unfinished_setups(
    engine: &dyn ContainerEngine,
    state: &LocalState,
) -> Result<Vec<String>, PgError> {
    let containers = engine
        .database_setup_containers()
        .await
        .map_err(PgError::Engine)?;
    let mut removed = Vec::new();
    for found in containers {
        // Tied to a database by its label and its name, and to this Agent's own record of an unfinished setup.
        // FS18/FS23: the setup, the diagnostic listing and both marker helpers, each named with its database's id.
        // The longer marker name is tried first, since the shorter one is a prefix of it.
        let Some(uuid) = SETUP_SIDE_NAMES
            .iter()
            .find_map(|prefix| found.name.strip_prefix(prefix))
        else {
            continue;
        };
        if found.workload != format!("pgdb-{uuid}") {
            continue;
        }
        match state.setup_record(&found.workload) {
            Ok(Some(setup)) if !setup.complete => {}
            // The recovery of a complete setup reads its marker through a helper too. A helper or a listing never
            // serves, and nothing of this process runs yet, so it goes whatever the record says.
            Ok(Some(_)) if !found.name.starts_with("openinfra-pgsetup-") => {}
            _ => continue,
        }
        let observed = match engine.inspect(&found.id).await {
            Ok(observed) => observed,
            // Already gone: nothing to remove.
            Err(ExecutorError::NotFound(_)) => continue,
            Err(error) => return Err(PgError::Engine(error)),
        };
        if observed.running {
            engine.stop(&found.id).await.map_err(PgError::Engine)?;
            let mut stopped = false;
            for _ in 0..CONFIRM_TRIES {
                match engine.inspect(&found.id).await {
                    Ok(now) if !now.running => {
                        stopped = true;
                        break;
                    }
                    _ => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
                }
            }
            if !stopped {
                return Err(PgError::Refused(
                    "a setup container could not be confirmed stopped: kept, nothing else is cleared"
                        .into(),
                ));
            }
        }
        engine.remove(&found.id).await.map_err(PgError::Engine)?;
        removed.push(found.id);
    }
    Ok(removed)
}
