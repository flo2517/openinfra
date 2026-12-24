//! Backup job of a managed PostgreSQL instance (ADR-058 amendment 2).
//!
//! The job is a container from the same pinned image (it ships `pg_basebackup`). It streams a
//! consistent base backup as a tar on stdout, and the tenant side seals it. The job never mounts
//! the data volume, never sees the superuser password, and gets its own replication-only
//! credential through a password file, not the environment. It starts only while the epoch fence
//! allows writes. A refused fence refuses the backup; there is no clean-stop fallback for a
//! writer that is not current.

use crate::rules::DATABASE_CA_NAME;
use crate::{validate_ident, validate_image, PgError, PgSpec, Placement, SECRETS_MOUNT_PATH};
use agent_core::epoch_fence::EpochFence;
use agent_executor::{ContainerEngine, ContainerSpec};
use std::path::PathBuf;

/// The job's password file, under the secrets mount. The file holds one `.pgpass` line.
pub const PGPASS_SECRET_NAME: &str = "pgpass";
/// libpq reads the replication credential from this file.
pub const PGPASS_ENV: &str = "PGPASSFILE";
/// The job's client certificate and key (ADR-058 amendment 4): made for this job, valid ten minutes, mounted under the secrets path.
pub const JOB_CERT_NAME: &str = "job.crt";
pub const JOB_KEY_NAME: &str = "job.key";

/// The container spec of one base backup, refused unless the fence allows writes now.
///
/// `host` is the instance's name on the tenant's own network, and `network` is that network from
/// `ContainerEngine::ensure_tenant_network`. The job joins only that network, with the disk limits
/// of the database and no published port. The placement must allow the tenant (ADR-079 §6).
#[allow(clippy::too_many_arguments)] // each input is distinct and checked: engine, spec, fence, placement, time, host, role, secrets
pub async fn backup_job(
    engine: &dyn ContainerEngine,
    spec: &PgSpec,
    fence: &EpochFence<String>,
    placement: &Placement,
    now_ms: u64,
    host: &str,
    job_role: &str,
    secrets_dir: PathBuf,
) -> Result<ContainerSpec, PgError> {
    fence.check_write(now_ms).map_err(PgError::Fenced)?;
    // DP1: the job's network is the placement's tenant network, derived here, never passed in.
    let network = engine.ensure_tenant_network(&placement.grant).await?;
    validate_image(&spec.image)?;
    validate_ident("backup role", job_role)?;
    if host.is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(PgError::Refused(
            "backup host must be a plain DNS name".into(),
        ));
    }
    let mut labels = std::collections::HashMap::new();
    labels.insert(
        "openinfra.kind".to_string(),
        "managed-postgres-backup".to_string(),
    );
    labels.insert(
        "openinfra.workload".to_string(),
        crate::database_secret_key(spec.workload_id),
    );
    Ok(ContainerSpec {
        name: format!("openinfra-pgbackup-{}", spec.workload_id),
        image: spec.image.clone(),
        labels,
        memory_bytes: spec.memory_bytes,
        nano_cpus: spec.nano_cpus,
        pids_limit: spec.pids_limit,
        egress_mbps: 0,
        volume_mounts: Vec::new(),
        security_group_rules: None,
        secrets_dir: Some(secrets_dir),
        gpu_device_ids: Vec::new(),
        disk_quota: Some(spec.disk_limits),
        network: Some(network),
        env: vec![
            format!("{PGPASS_ENV}={SECRETS_MOUNT_PATH}/{PGPASS_SECRET_NAME}"),
            // Refuses any server that does not answer with SCRAM: a container under the database's
            // name gets no clear password (review DP1).
            // Amendment 4: the job has no password. A certificate login sends no password request, so a scram
            // requirement would refuse every connection (measured on PostgreSQL 16 and 18.7).
            "PGREQUIREAUTH=none".to_string(),
            // The job's own certificate and key, made for this job and mounted under the secrets path.
            format!("PGSSLCERT={SECRETS_MOUNT_PATH}/{JOB_CERT_NAME}"),
            format!("PGSSLKEY={SECRETS_MOUNT_PATH}/{JOB_KEY_NAME}"),
            // DP24: the server's certificate is checked, host name included, against the server
            // certificate the Agent mounted. Without this the job would accept any server answering
            // under the database's name.
            "PGSSLMODE=verify-full".to_string(),
            // The database's own authority, not the server's certificate: the server certificate is signed by it.
            format!("PGSSLROOTCERT={SECRETS_MOUNT_PATH}/{DATABASE_CA_NAME}"),
        ],
        cmd: vec![
            "pg_basebackup".into(),
            "-h".into(),
            host.into(),
            "-p".into(),
            "5432".into(),
            "-U".into(),
            job_role.into(),
            "-D".into(),
            "-".into(),
            "-Ft".into(),
            // DP24: `-X stream` cannot write a tar to stdout (PostgreSQL refuses it). `fetch` collects
            // the WAL the backup needs after the data, so the tar is complete and consistent.
            "-X".into(),
            "fetch".into(),
            "-c".into(),
            "fast".into(),
            "-w".into(),
        ],
    })
}

/// Magic of the backup trailer (the Go side reads the same layout, `tenantobjects.BackupTrailer`).
pub const BACKUP_MAGIC: &[u8; 8] = b"OIPGBK2\0";
/// Trailer length: magic (8) || writer epoch BE u32 (4) || body length BE u64 (8) || sha256 (32).
pub const BACKUP_TRAILER_LEN: usize = 52;

/// Runs after the last byte of the base backup, before its trailer is written. The epoch fence is
/// checked again: if this node lost the writer role during the backup, or the epoch moved, the
/// function refuses and no trailer is written, so the stream is never stored as a complete backup.
/// Returns the writer epoch to record in the trailer.
pub fn finish_backup(
    fence: &EpochFence<String>,
    now_ms: u64,
    started_epoch: u32,
) -> Result<u32, PgError> {
    let epoch = fence.check_write(now_ms).map_err(PgError::Fenced)?;
    if epoch != started_epoch {
        return Err(PgError::Fenced(
            agent_core::epoch_fence::Refusal::EpochChangedDuringWrite {
                started: started_epoch,
                now: epoch,
            },
        ));
    }
    Ok(epoch)
}

/// The trailer for a body of `body_len` bytes with digest `body_sha256`, in writer epoch `epoch`.
pub fn backup_trailer(
    epoch: u32,
    body_len: u64,
    body_sha256: [u8; 32],
) -> [u8; BACKUP_TRAILER_LEN] {
    let mut out = [0u8; BACKUP_TRAILER_LEN];
    out[..8].copy_from_slice(BACKUP_MAGIC);
    out[8..12].copy_from_slice(&epoch.to_be_bytes());
    out[12..20].copy_from_slice(&body_len.to_be_bytes());
    out[20..].copy_from_slice(&body_sha256);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::epoch_fence::Observation;

    fn fence_writer(epoch: u32) -> EpochFence<String> {
        let mut f = EpochFence::new("agent-a".to_string(), 10_000);
        f.observe(
            Observation {
                epoch,
                writer: "agent-a".to_string(),
                finalized_height: 1,
            },
            0,
        )
        .unwrap();
        f
    }

    #[test]
    fn a_changed_epoch_refuses_the_finish() {
        assert!(finish_backup(&fence_writer(4), 0, 3).is_err());
        assert_eq!(finish_backup(&fence_writer(4), 0, 4).unwrap(), 4);
    }

    #[test]
    fn the_trailer_matches_the_shared_layout() {
        let t = backup_trailer(7, 3, [0xab; 32]);
        assert_eq!(&t[..8], BACKUP_MAGIC);
        assert_eq!(&t[8..12], &7u32.to_be_bytes());
        assert_eq!(&t[12..20], &3u64.to_be_bytes());
        assert_eq!(t.len(), BACKUP_TRAILER_LEN);
    }
}
