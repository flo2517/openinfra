//! The only way a database's container is started (DP103, DP112). `prepare_start` makes an `AccessChecked`
//! proof; `start_checked` takes one. The proof's field is private to this module, so no other module can
//! make one, and a start that skips the access check cannot be written.

use crate::{rules, PgError, HBA_FILE_NAME};
use agent_executor::ContainerEngine;

/// Proof that a database's access file named the tenant network's subnet, as Docker gives it, when the
/// container was started. Only `prepare_start` makes one, and only `start_checked` takes one, so a start that
/// does not check the file cannot be written.
pub struct AccessChecked {
    container_id: String,
}

/// Reads the subnet of `container_id` back from Docker now, and makes the access file's backup line name it
/// (DP103). A file that names another subnet is rewritten, atomically, before the server starts; a network
/// that was made again with another subnet therefore cannot cut the backups or let another subnet in.
pub async fn prepare_start(
    engine: &dyn ContainerEngine,
    store: &agent_executor::SecretStore,
    secret_key: &str,
    container_id: &str,
) -> Result<AccessChecked, PgError> {
    let subnet = engine.container_tenant_subnet(container_id).await?;
    let path = store.dir_for(secret_key).join(HBA_FILE_NAME);
    let current = std::fs::read_to_string(&path).map_err(|error| {
        PgError::Refused(format!(
            "the access file is not read, so nothing is started: {error}"
        ))
    })?;
    let wanted = rules::with_backup_subnet(&current, &subnet)?;
    if wanted != current {
        store
            .rotate(secret_key, HBA_FILE_NAME, wanted.as_bytes())
            .map_err(PgError::Engine)?;
    }
    Ok(AccessChecked {
        container_id: container_id.to_string(),
    })
}

/// Starts the container that `proof` was made for. The only way a database's container is started.
pub async fn start_checked(
    engine: &dyn ContainerEngine,
    proof: AccessChecked,
    mounts: agent_core::gate::StartMounts<'_>,
) -> Result<(), PgError> {
    engine.start(&proof.container_id, mounts).await?;
    Ok(())
}
