//! The Docker side of the one-moment read (ADR-057 Amendment 6): finds the
//! containers that mount a volume, and pauses and resumes them. It starts none:
//! the start path asks [`Gate::begin_start`], then the executor's engine, which
//! checks the network policy (ADR-079).
//!
//! Only running or paused containers can write, so only those are considered. A
//! container is Agent-owned when it carries the executor's `openinfra.managed=true`
//! label. A container that mounts the volume without that label makes the pass
//! refuse (see `pause::read_in_one_moment`).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use bollard::container::ListContainersOptions;
use bollard::Docker;

use crate::pause::{Gate, Mount, Runtime, CONTAINER_GONE};

/// The label the executor puts on every container it runs.
pub const MANAGED_LABEL: &str = "openinfra.managed";
/// The label the executor puts on a workload's container: whose it is.
pub const WORKLOAD_LABEL: &str = "openinfra.workload_id";

pub struct DockerRuntime {
    docker: Docker,
    tokio: tokio::runtime::Runtime,
    gate: Gate,
}

impl DockerRuntime {
    /// Connects through the local defaults, the same way the executor does.
    pub fn connect(gate: Gate) -> Result<Self, String> {
        let docker = Docker::connect_with_local_defaults().map_err(|e| e.to_string())?;
        let tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            docker,
            tokio,
            gate,
        })
    }

    /// Resolves a named volume to the mountpoint its data sits at. A pass calls this
    /// once, just before it reads, and the caller takes the result as the volume's
    /// path. The volume folder comes from the daemon's own data root, not a fixed
    /// path. A volume that does not exist, or that fails the checks, is refused.
    pub fn resolve_volume(&self, name: &str) -> Result<PathBuf, String> {
        let info = self
            .tokio
            .block_on(self.docker.info())
            .map_err(|e| format!("volume {name}: {e}"))?;
        let root = PathBuf::from(
            info.docker_root_dir
                .ok_or_else(|| format!("volume {name}: the daemon reports no data root"))?,
        )
        .join("volumes");
        let volume = self
            .tokio
            .block_on(self.docker.inspect_volume(name))
            .map_err(|e| format!("volume {name}: {e}"))?;
        refuse_bind_options(&volume.options).map_err(|e| format!("volume {name}: {e}"))?;
        let mountpoint = check_local_volume(&volume.driver, Path::new(&volume.mountpoint), &root)
            .map_err(|e| format!("volume {name}: {e}"))?;
        // A symlink inside the folder must not lead the read elsewhere.
        let real = std::fs::canonicalize(&mountpoint).map_err(|e| format!("volume {name}: {e}"))?;
        if !real.starts_with(&root) {
            return Err(format!(
                "volume {name}: its data resolves outside {}",
                root.display()
            ));
        }
        Ok(real)
    }

    /// Whether the Docker daemon answers. Tests use it to skip without Docker.
    pub fn available(&self) -> bool {
        self.tokio.block_on(self.docker.ping()).is_ok()
    }

    /// The gate the passes hold volumes in. The Agent's container engine is built
    /// with this same gate, and it is the one start path: nothing else starts a
    /// container.
    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    fn inspect(&self, id: &str) -> Result<bollard::models::ContainerInspectResponse, String> {
        self.tokio
            .block_on(self.docker.inspect_container(id, None))
            .map_err(gone_or)
    }
}

/// The runtime's text for an error, with a container the daemon no longer has
/// reported as `CONTAINER_GONE`, so a release can count it as done.
fn gone_or(e: bollard::errors::Error) -> String {
    match e {
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        } => CONTAINER_GONE.to_owned(),
        other => other.to_string(),
    }
}

/// Where the pause record sits beside the Agent's state. It is named after the state
/// file, so a record from one Agent is never read by another.
pub fn pause_record_path(state_path: &Path) -> PathBuf {
    let mut name = state_path.as_os_str().to_owned();
    name.push("-pause-record");
    PathBuf::from(name)
}

/// Recovers a pause record a crash left, before the Agent starts any container. It
/// connects to Docker only when a record exists. Never raises (see `recover_at_start`).
pub fn recover_pauses_at_start(state_path: &Path, gate: Gate) -> bool {
    // PZ9: recovery and a snapshot pass in this process take the same lock. While a
    // pass runs, recovery leaves its record and containers alone and waits for the
    // next tick; it returns ok because nothing failed.
    let _pass = match gate.begin_pass() {
        Some(guard) => guard,
        None => return true,
    };
    let record = crate::pause::PauseRecord::new(pause_record_path(state_path));
    if !record.exists() {
        return true;
    }
    match DockerRuntime::connect(gate.clone()) {
        Ok(rt) => crate::pause::recover_at_start(&rt, &record),
        Err(e) => {
            tracing::error!(
                error = %e,
                "a snapshot pause record exists but Docker could not be reached; the Agent starts anyway"
            );
            false
        }
    }
}

/// Docker's local volume directory. A named volume a pass reads must keep its data
/// under it.
pub const DOCKER_VOLUME_ROOT: &str = "/var/lib/docker/volumes";

/// A local volume whose options name a device or a type is a bind of some other
/// path, not a folder under Docker's directory, so the pass refuses it.
pub fn refuse_bind_options(options: &HashMap<String, String>) -> Result<(), String> {
    if options.contains_key("device") || options.contains_key("type") {
        return Err(
            "its options name a device or a type; only a plain local volume is read".into(),
        );
    }
    Ok(())
}

/// The checks a named volume must pass before a pass reads it: a local driver, and a
/// mountpoint strictly under `root`, with no `..` in it. Returns the mountpoint. The
/// canonical path is checked again at resolve time, which needs the file system.
pub fn check_local_volume(driver: &str, mountpoint: &Path, root: &Path) -> Result<PathBuf, String> {
    if driver != "local" {
        return Err(format!("driver {driver:?} is not local"));
    }
    if mountpoint
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("mountpoint {mountpoint:?} has a .. component"));
    }
    if mountpoint == root || !mountpoint.starts_with(root) {
        return Err(format!("mountpoint {mountpoint:?} is outside {root:?}"));
    }
    Ok(mountpoint.to_path_buf())
}

/// True when one path is the other or contains it: a container that mounts a
/// parent of the volume, or a directory inside it, can still write to it.
fn overlaps(volume: &Path, source: &Path) -> bool {
    volume.starts_with(source) || source.starts_with(volume)
}

impl Runtime for DockerRuntime {
    fn mounts(&self, volume: &Path) -> Result<Vec<Mount>, String> {
        let list = self
            .tokio
            .block_on(
                self.docker
                    .list_containers(Some(ListContainersOptions::<String> {
                        all: true,
                        ..Default::default()
                    })),
            )
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for summary in list {
            let Some(id) = summary.id else { continue };
            let info = match self.inspect(&id) {
                // Removed since the list was read, so it cannot write any more.
                Err(e) if e == CONTAINER_GONE => continue,
                info => info?,
            };
            let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
            let paused = info.state.as_ref().and_then(|s| s.paused).unwrap_or(false);
            if !running && !paused {
                continue; // a stopped container cannot write
            }
            let touches = info.mounts.unwrap_or_default().iter().any(|m| {
                m.source
                    .as_deref()
                    .is_some_and(|src| overlaps(volume, Path::new(src)))
            });
            if !touches {
                continue;
            }
            let labels: HashMap<String, String> =
                info.config.and_then(|c| c.labels).unwrap_or_default();
            let agent_owned = labels.get(MANAGED_LABEL).map(String::as_str) == Some("true");
            let workload_id = labels.get(WORKLOAD_LABEL).cloned();
            out.push(Mount {
                container: id,
                agent_owned,
                workload_id,
            });
        }
        Ok(out)
    }

    fn agent_owned(&self, container: &str) -> Result<bool, String> {
        let info = self.inspect(container)?;
        let labels = info.config.and_then(|c| c.labels).unwrap_or_default();
        Ok(labels.get(MANAGED_LABEL).map(String::as_str) == Some("true"))
    }

    fn is_paused(&self, container: &str) -> Result<bool, String> {
        let info = self.inspect(container)?;
        Ok(info.state.and_then(|s| s.paused).unwrap_or(false))
    }

    fn pause(&self, container: &str) -> Result<(), String> {
        self.tokio
            .block_on(self.docker.pause_container(container))
            .map_err(gone_or)
    }

    fn unpause(&self, container: &str) -> Result<(), String> {
        self.tokio
            .block_on(self.docker.unpause_container(container))
            .map_err(gone_or)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A daemon that lists one container and answers every other request with
    /// `status`.
    fn daemon_listing_one_container(status: &'static str) -> DockerRuntime {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    let read = stream.read(&mut chunk).unwrap();
                    assert!(read > 0, "request cut short");
                    request.extend_from_slice(&chunk[..read]);
                }
                let request = String::from_utf8_lossy(&request);
                let (status, body) = if request.contains("/containers/json") {
                    ("200 OK", r#"[{"Id":"removed-meanwhile"}]"#)
                } else {
                    (status, r#"{"message":"no"}"#)
                };
                let length = body.len();
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {length}\r\n\r\n{body}"
                )
                .unwrap();
            }
        });
        let mut rt = DockerRuntime::connect(Gate::new()).unwrap();
        rt.docker = Docker::connect_with_http(&address, 5, bollard::API_DEFAULT_VERSION).unwrap();
        rt
    }

    /// Any container of the machine may be removed while a pass reads the list.
    #[test]
    fn a_container_removed_while_the_list_is_read_is_not_a_writer() {
        let volume = Path::new("/var/lib/docker/volumes/v/_data");
        let rt = daemon_listing_one_container("404 Not Found");
        assert!(rt.mounts(volume).unwrap().is_empty());
        // Any other error still stops the pass: the container may be a writer.
        let rt = daemon_listing_one_container("500 Internal Server Error");
        assert!(rt.mounts(volume).is_err());
    }

    /// PZ9: the recovery timer does nothing while a pass runs in this process, so a
    /// running pass's record and containers are left to the pass.
    #[test]
    fn the_recovery_timer_waits_while_a_pass_runs_in_this_process() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("timer-pz9-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("state.json");
        let record = crate::pause::PauseRecord::new(pause_record_path(&state));
        record.write(&["app".to_string()]).unwrap();
        let gate = Gate::new();
        let _pass = gate.begin_pass().expect("the running pass holds the lock");
        assert!(recover_pauses_at_start(&state, gate.clone()));
        assert!(
            record.exists(),
            "the timer left the running pass's record alone"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    use crate::pause::{StartMounts, VolumeRef};

    #[test]
    fn the_pause_record_sits_beside_the_state_file() {
        assert_eq!(
            pause_record_path(Path::new("/var/lib/openinfra/state")),
            PathBuf::from("/var/lib/openinfra/state-pause-record")
        );
    }

    #[test]
    fn a_volume_whose_options_name_a_device_or_a_type_is_refused() {
        let plain: HashMap<String, String> = HashMap::new();
        assert!(refuse_bind_options(&plain).is_ok());
        let bind = HashMap::from([
            ("type".to_string(), "none".to_string()),
            ("device".to_string(), "/srv/data".to_string()),
        ]);
        assert!(refuse_bind_options(&bind).is_err());
    }

    #[test]
    fn a_named_volume_must_be_local_and_under_docker_s_volume_directory() {
        let root = Path::new(DOCKER_VOLUME_ROOT);
        let ok = Path::new("/var/lib/docker/volumes/pg-data/_data");
        assert_eq!(check_local_volume("local", ok, root).unwrap(), ok);
        assert!(
            check_local_volume("nfs", ok, root).is_err(),
            "a non-local driver passed"
        );
        assert!(
            check_local_volume("local", Path::new("/srv/volume"), root).is_err(),
            "a mountpoint outside the directory passed"
        );
        assert!(
            check_local_volume("local", root, root).is_err(),
            "the directory itself passed"
        );
        assert!(
            check_local_volume(
                "local",
                Path::new("/var/lib/docker/volumes/x/../../../etc"),
                root
            )
            .is_err(),
            "a .. component passed"
        );
    }

    #[test]
    fn overlap_covers_parents_children_and_the_volume_itself() {
        let v = Path::new("/var/lib/vol/a");
        assert!(overlaps(v, Path::new("/var/lib/vol/a")));
        assert!(overlaps(v, Path::new("/var/lib/vol")));
        assert!(overlaps(v, Path::new("/var/lib/vol/a/sub")));
        assert!(!overlaps(v, Path::new("/var/lib/vol/ab")));
        assert!(!overlaps(v, Path::new("/var/lib/other")));
    }

    /// Runs against a real Docker daemon: pauses a container that mounts a
    /// volume, reads the volume while it is paused, and checks the container
    /// resumes. Skipped when Docker is absent or no small image is present.
    #[test]
    fn docker_pause_round_trip_when_docker_is_present() {
        let Ok(rt) = DockerRuntime::connect(Gate::new()) else {
            eprintln!("skipped: no Docker client");
            return;
        };
        if !rt.available() {
            eprintln!("skipped: the Docker daemon does not answer");
            return;
        }
        // The image is named by the environment, pinned by digest, and must already
        // be on the machine: `docker pull <image>` first. Without it the test skips.
        let Ok(image) = std::env::var("OPENINFRA_PAUSE_TEST_IMAGE") else {
            eprintln!("skipped: set OPENINFRA_PAUSE_TEST_IMAGE to a pulled busybox image, pinned by digest");
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let volume = std::env::temp_dir().join(format!("pause-docker-{nanos}"));
        std::fs::create_dir_all(&volume).unwrap();
        let name = format!("openinfra-pause-test-{nanos}");
        let host = volume.to_string_lossy().to_string();
        let config = bollard::container::Config {
            image: Some(image),
            cmd: Some(vec!["sleep".to_string(), "600".to_string()]),
            labels: Some(HashMap::from([
                (MANAGED_LABEL.to_string(), "true".to_string()),
                (WORKLOAD_LABEL.to_string(), "w1".to_string()),
            ])),
            host_config: Some(bollard::models::HostConfig {
                binds: Some(vec![format!("{host}:/data")]),
                // ADR-079: the engine starts only on a covered network.
                network_mode: Some("none".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let created = rt
            .tokio
            .block_on(rt.docker.create_container(
                Some(bollard::container::CreateContainerOptions {
                    name: name.clone(),
                    platform: None,
                }),
                config,
            ))
            .expect("create the test container");
        start_via_engine(&rt, &created.id, StartMounts::NoVolumes)
            .expect("start the test container");

        let record_dir = std::env::temp_dir().join(format!("pause-docker-rec-{nanos}"));
        std::fs::create_dir_all(&record_dir).unwrap();
        let record = crate::pause::PauseRecord::new(record_dir.join("pause-record"));
        let gate = rt.gate().clone();
        let during = crate::pause::read_in_one_moment(
            &rt,
            &crate::pause::SyncFs,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            crate::pause::DEFAULT_PAUSE_CEILING,
            || {
                let paused = rt.is_paused(&created.id)?;
                let refused = gate.check_start(&created.id, &[]).is_err();
                Ok::<_, String>((paused, refused))
            },
        )
        .expect("the pass");
        assert_eq!(
            during,
            (true, true),
            "paused during the read, and a start is refused"
        );
        assert!(
            !rt.is_paused(&created.id).unwrap(),
            "resumed after the pass"
        );

        let _ = rt.tokio.block_on(rt.docker.remove_container(
            &created.id,
            Some(bollard::container::RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        ));
        let _ = std::fs::remove_dir_all(&volume);
        let _ = std::fs::remove_dir_all(&record_dir);
    }

    /// Starts a container through the Agent's engine, the one start path, with the
    /// runtime's gate.
    fn start_via_engine(rt: &DockerRuntime, id: &str, mounts: StartMounts) -> Result<(), String> {
        let engine = agent_executor::BollardEngine::connect_with_gate(rt.gate().clone())
            .map_err(|e| e.to_string())?;
        rt.tokio
            .block_on(agent_executor::ContainerEngine::start(&engine, id, mounts))
            .map_err(|e| e.to_string())
    }

    /// Starts a managed container for the real-daemon tests and returns its id. The
    /// caller checks the daemon and the image first.
    fn managed_container(rt: &DockerRuntime, image: &str, host: &str, name: &str) -> String {
        let config = bollard::container::Config {
            image: Some(image.to_string()),
            cmd: Some(vec!["sleep".to_string(), "600".to_string()]),
            labels: Some(HashMap::from([
                (MANAGED_LABEL.to_string(), "true".to_string()),
                (WORKLOAD_LABEL.to_string(), "w1".to_string()),
            ])),
            host_config: Some(bollard::models::HostConfig {
                binds: Some(vec![format!("{host}:/data")]),
                // ADR-079: the engine starts only on a covered network.
                network_mode: Some("none".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let created = rt
            .tokio
            .block_on(rt.docker.create_container(
                Some(bollard::container::CreateContainerOptions {
                    name: name.to_string(),
                    platform: None,
                }),
                config,
            ))
            .expect("create the test container");
        start_via_engine(rt, &created.id, StartMounts::NoVolumes)
            .expect("start the test container");
        created.id
    }

    /// Opens the real daemon and the pinned image, or skips the test.
    fn daemon_and_image() -> Option<(DockerRuntime, String)> {
        let rt = DockerRuntime::connect(Gate::new()).ok()?;
        if !rt.available() {
            eprintln!("skipped: the Docker daemon does not answer");
            return None;
        }
        let Ok(image) = std::env::var("OPENINFRA_PAUSE_TEST_IMAGE") else {
            eprintln!("skipped: set OPENINFRA_PAUSE_TEST_IMAGE to a pulled image");
            return None;
        };
        Some((rt, image))
    }

    #[test]
    fn docker_crash_recovery_resumes_the_paused_container_and_the_next_pass_runs() {
        let Some((rt, image)) = daemon_and_image() else {
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pause-crash-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.to_string_lossy().to_string();
        let id = managed_container(&rt, &image, &host, &format!("oi-crash-{nanos}"));
        // The Agent died mid-pass: the container is paused and its record is on disk.
        rt.pause(&id).expect("pause");
        let record = crate::pause::PauseRecord::new(dir.join("pause-record"));
        record.write(std::slice::from_ref(&id)).unwrap();
        assert!(
            crate::pause::recover_at_start(&rt, &record),
            "recovery failed"
        );
        assert!(!record.exists(), "the record stayed after recovery");
        assert!(!rt.is_paused(&id).unwrap(), "the container stayed paused");
        // The next pass runs: no record stands in its way.
        let gate = Gate::new();
        let out = crate::pause::read_in_one_moment(
            &rt,
            &crate::pause::SyncFs,
            &gate,
            &crate::pause::PauseRecord::new(dir.join("pause-record")),
            VolumeRef {
                name: "vol",
                path: &dir,
                workload_id: "w1",
            },
            crate::pause::DEFAULT_PAUSE_CEILING,
            || Ok::<_, String>(7),
        )
        .expect("the next pass after recovery");
        assert_eq!(out, 7);
        let _ = rt.tokio.block_on(rt.docker.remove_container(
            &id,
            Some(bollard::container::RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        ));
    }

    #[test]
    fn docker_start_of_a_container_mounting_a_held_volume_is_refused_before_docker_is_called() {
        let Some((rt, image)) = daemon_and_image() else {
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // A new container, created but not started, that mounts the held volume by name.
        let config = bollard::container::Config {
            image: Some(image),
            cmd: Some(vec!["sleep".to_string(), "600".to_string()]),
            host_config: Some(bollard::models::HostConfig {
                network_mode: Some("none".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let created = rt
            .tokio
            .block_on(rt.docker.create_container(
                Some(bollard::container::CreateContainerOptions {
                    name: format!("oi-held-{nanos}"),
                    platform: None,
                }),
                config,
            ))
            .expect("create the test container");
        rt.gate.hold(&["some-other".to_string()], "pg-data");
        let refused =
            start_via_engine(&rt, &created.id, StartMounts::Volumes(&["pg-data"])).unwrap_err();
        assert!(refused.contains("snapshot pass"), "{refused}");
        rt.gate.release_all(&["some-other".to_string()], "pg-data");
        let _ = rt.tokio.block_on(rt.docker.remove_container(
            &created.id,
            Some(bollard::container::RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        ));
    }

    #[test]
    fn docker_mounts_report_the_workload_label_of_each_writer() {
        let Some((rt, image)) = daemon_and_image() else {
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pause-label-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.to_string_lossy().to_string();
        let config = bollard::container::Config {
            image: Some(image),
            cmd: Some(vec!["sleep".to_string(), "600".to_string()]),
            labels: Some(HashMap::from([
                (MANAGED_LABEL.to_string(), "true".to_string()),
                (WORKLOAD_LABEL.to_string(), "w9".to_string()),
            ])),
            host_config: Some(bollard::models::HostConfig {
                binds: Some(vec![format!("{host}:/data")]),
                // ADR-079: the engine starts only on a covered network.
                network_mode: Some("none".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let name = format!("oi-label-{nanos}");
        let created = rt
            .tokio
            .block_on(rt.docker.create_container(
                Some(bollard::container::CreateContainerOptions {
                    name: name.clone(),
                    platform: None,
                }),
                config,
            ))
            .expect("create the test container");
        start_via_engine(&rt, &created.id, StartMounts::NoVolumes)
            .expect("start the test container");
        let found = rt.mounts(&dir).expect("list the writers");
        let _ = rt.tokio.block_on(rt.docker.remove_container(
            &created.id,
            Some(bollard::container::RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        ));
        assert_eq!(found.len(), 1, "the volume's one writer was not listed");
        assert_eq!(found[0].workload_id.as_deref(), Some("w9"));
        assert!(found[0].agent_owned);
    }
}
