//! The completion marker on the volume. A short helper container of the
//! pinned image reads or writes it; the answer comes back as an exit status, never as output. The marker lives
//! in the volume's root, outside PGDATA, so a base backup does not carry it.

use crate::first_start::{marker_bytes, MarkerRead};
use crate::rules::DATA_DIR;
use agent_core::local_state::VolumeMount;
use agent_executor::SECRETS_MOUNT_PATH;
use agent_executor::{ContainerEngine, ContainerSpec, DiskQuota, ExecutorError, TenantNetwork};
use std::path::PathBuf;
use std::time::Duration;

/// The marker's file name, in the volume's root (not in PGDATA).
pub const MARKER_FILE: &str = ".openinfra-marker";
/// The name of the expected marker bytes in the helper's secret folder.
pub const EXPECTED_NAME: &str = "expected";
/// The helper's time limit: a helper that outlives it is stopped and its answer is unknown.
pub const HELPER_TIME_LIMIT: Duration = Duration::from_secs(60);

fn marker_path() -> String {
    format!("{DATA_DIR}/{MARKER_FILE}")
}

/// The helper that reads the marker. Exit 0: it matches. Exit 3: there is no marker. Exit 1: another one.
/// The volume is mounted read-only; the expected bytes come from the helper's secret folder.
pub fn check_spec(
    image: &str,
    volume: &str,
    expected_dir: PathBuf,
    name: &str,
    run_as: &str,
    disk_limits: DiskQuota,
) -> ContainerSpec {
    let script = format!(
        "if [ ! -e {p} ]; then exit 3; fi; cmp -s {s}/{e} {p}; exit $?",
        p = marker_path(),
        s = SECRETS_MOUNT_PATH,
        e = EXPECTED_NAME
    );
    ContainerSpec {
        disk_quota: Some(disk_limits),
        ..helper_spec(image, volume, expected_dir, name, script, true, run_as)
    }
}

/// The helper that writes the marker, then syncs the volume. Exit 0 is written.
pub fn write_spec(
    image: &str,
    volume: &str,
    expected_dir: PathBuf,
    name: &str,
    run_as: &str,
    disk_limits: DiskQuota,
) -> ContainerSpec {
    let script = format!(
        "cp {s}/{e} {p} && sync; exit $?",
        p = marker_path(),
        s = SECRETS_MOUNT_PATH,
        e = EXPECTED_NAME
    );
    ContainerSpec {
        disk_quota: Some(disk_limits),
        ..helper_spec(image, volume, expected_dir, name, script, false, run_as)
    }
}

/// The labels of a helper of one database: the kind every database container carries, and the workload
/// label of the database the helper's name names (its name ends in the workload id).
fn helper_labels(name: &str) -> std::collections::HashMap<String, String> {
    let uuid = name
        .trim_start_matches("openinfra-pgmarker-check-")
        .trim_start_matches("openinfra-pgmarker-");
    let mut labels = std::collections::HashMap::new();
    labels.insert("openinfra.kind".to_string(), "managed-postgres".to_string());
    labels.insert("openinfra.workload".to_string(), format!("pgdb-{uuid}"));
    labels
}

fn helper_spec(
    image: &str,
    volume: &str,
    expected_dir: PathBuf,
    name: &str,
    script: String,
    read_only: bool,
    run_as: &str,
) -> ContainerSpec {
    ContainerSpec {
        network_alias: None,
        network: None::<TenantNetwork>,
        isolated: true,
        user: Some(run_as.to_string()),
        name: name.to_string(),
        image: image.to_string(),
        // FS18: the helper carries the database's labels, so a helper left by a stopped Agent is listed and
        // cleared at the start like the setup container is.
        labels: helper_labels(name),
        memory_bytes: 64 << 20,
        nano_cpus: 500_000_000,
        pids_limit: 64,
        egress_mbps: 0,
        volume_mounts: vec![VolumeMount {
            volume_name: volume.to_string(),
            mount_path: DATA_DIR.to_string(),
            read_only,
        }],
        disk_quota: None,
        security_group_rules: None,
        secrets_dir: Some(expected_dir),
        init_dir: None,
        gpu_device_ids: Vec::new(),
        env: Vec::new(),
        cmd: vec!["sh".into(), "-c".into(), script],
    }
}

/// Maps the helper's exit status to the marker's reading. A helper that did not answer is `Unknown`.
pub fn read_from_exit(status: Option<i64>) -> MarkerRead {
    match status {
        Some(0) => MarkerRead::Matches,
        Some(1) => MarkerRead::Other,
        Some(3) => MarkerRead::Absent,
        _ => MarkerRead::Unknown,
    }
}

/// Reads the marker through a helper: the helper is created, run to its end within the limit, and removed.
pub async fn check(
    engine: &dyn ContainerEngine,
    spec: &ContainerSpec,
    volume: &str,
) -> Result<MarkerRead, ExecutorError> {
    let id = engine.create(spec).await?;
    let status = async {
        engine
            .start(&id, agent_core::gate::StartMounts::Volumes(&[volume]))
            .await?;
        engine.wait_exit(&id, HELPER_TIME_LIMIT).await
    }
    .await;
    if matches!(status, Ok(None)) {
        let _ = engine.stop(&id).await;
    }
    let removed = engine.remove(&id).await;
    match (status, removed) {
        (Ok(status), Ok(())) => Ok(read_from_exit(status)),
        // A helper that cannot be removed is reported: the caller keeps the volume.
        (_, Err(error)) => Err(error),
        (Err(error), _) => Err(error),
    }
}

/// Writes the marker through a helper. `Ok(true)` only when the helper exited 0.
pub async fn write(
    engine: &dyn ContainerEngine,
    spec: &ContainerSpec,
    volume: &str,
) -> Result<bool, ExecutorError> {
    let id = engine.create(spec).await?;
    let status = async {
        engine
            .start(&id, agent_core::gate::StartMounts::Volumes(&[volume]))
            .await?;
        engine.wait_exit(&id, HELPER_TIME_LIMIT).await
    }
    .await;
    if matches!(status, Ok(None)) {
        let _ = engine.stop(&id).await;
    }
    engine.remove(&id).await?;
    Ok(matches!(status, Ok(Some(0))))
}

/// The bytes the marker must hold, for the expected folder.
pub fn expected_bytes(genesis: &[u8; 32], lease: u64) -> Vec<u8> {
    marker_bytes(genesis, lease).to_vec()
}

/// The expected bytes as the caller gives them (the genesis and lease already packed).
pub fn expected_bytes_for(packed: &[u8]) -> Vec<u8> {
    packed.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: DiskQuota = DiskQuota {
        container_bytes: 1 << 30,
        volume_bytes: 1 << 30,
    };

    #[test]
    fn exit_statuses_map_to_the_readings_and_anything_else_is_unknown() {
        assert_eq!(read_from_exit(Some(0)), MarkerRead::Matches);
        assert_eq!(read_from_exit(Some(1)), MarkerRead::Other);
        assert_eq!(read_from_exit(Some(3)), MarkerRead::Absent);
        assert_eq!(read_from_exit(Some(2)), MarkerRead::Unknown);
        assert_eq!(read_from_exit(None), MarkerRead::Unknown);
    }

    #[test]
    fn the_check_reads_the_volume_only_and_the_write_writes_it() {
        let check = check_spec("img", "vol", PathBuf::from("/x"), "c", "999:999", LIMITS);
        assert!(check.isolated && check.network.is_none());
        assert!(check.volume_mounts[0].read_only, "the check never writes");
        let write = write_spec("img", "vol", PathBuf::from("/x"), "w", "999:999", LIMITS);
        assert_eq!(check.disk_quota, Some(LIMITS));
        assert_eq!(write.disk_quota, Some(LIMITS));
        assert!(!write.volume_mounts[0].read_only);
        assert!(write.cmd[2].contains("/var/lib/postgresql/.openinfra-marker"));
        assert!(
            !write.cmd[2].contains("/18/docker"),
            "the marker is outside PGDATA"
        );
    }

    #[test]
    fn the_expected_marker_is_64_bytes() {
        assert_eq!(expected_bytes(&[1u8; 32], 7).len(), 64);
    }

    /// On a real daemon: no marker reads as absent; a write exits 0; the marker then reads as a match, and
    /// another lease's marker as another. `cargo test -p agent-pgdb marker_on_a_real_daemon -- --ignored`.
    #[tokio::test]
    #[ignore = "needs dockerd and the pinned image"]
    async fn marker_on_a_real_daemon() {
        const PINNED: &str =
            "postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579";
        let engine = agent_executor::BollardEngine::connect().expect("docker");
        engine.prepare_image(PINNED).await.expect("image");
        let tag = uuid::Uuid::new_v4().simple().to_string();
        let volume = format!("oi-marker-{tag}");
        engine.ensure_volume(&volume, None).await.expect("volume");
        let dir = std::env::temp_dir().join(format!("oi-marker-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(EXPECTED_NAME), expected_bytes(&[9u8; 32], 4)).unwrap();
        // The daemon of this test may have no disk limit to give.
        let check_spec = ContainerSpec {
            disk_quota: None,
            ..check_spec(
                PINNED,
                &volume,
                dir.clone(),
                &format!("oi-mk-check-{tag}"),
                "999:999",
                LIMITS,
            )
        };
        let write_spec = ContainerSpec {
            disk_quota: None,
            ..write_spec(
                PINNED,
                &volume,
                dir.clone(),
                &format!("oi-mk-write-{tag}"),
                "999:999",
                LIMITS,
            )
        };
        assert_eq!(
            super::check(&engine, &check_spec, &volume)
                .await
                .expect("check"),
            MarkerRead::Absent
        );
        assert!(
            super::write(&engine, &write_spec, &volume)
                .await
                .expect("write"),
            "the write exits 0"
        );
        assert_eq!(
            super::check(&engine, &check_spec, &volume)
                .await
                .expect("check"),
            MarkerRead::Matches
        );
        std::fs::write(dir.join(EXPECTED_NAME), expected_bytes(&[9u8; 32], 5)).unwrap();
        assert_eq!(
            super::check(&engine, &check_spec, &volume)
                .await
                .expect("check"),
            MarkerRead::Other
        );
        let _ = std::process::Command::new("docker")
            .args(["volume", "rm", "-f", &volume])
            .output();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
