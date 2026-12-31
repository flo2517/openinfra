use super::*;
use agent_core::epoch_fence::Observation;
use agent_core::{ExecutorSettings, TenantAccount};
use agent_executor::{ContainerObservation, TenantNetwork, TenantNetworkGrant, WorkloadBandwidth};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Mutex;

const DIGEST: &str =
    "postgres@sha256:0000000000000000000000000000000000000000000000000000000000000001";

#[derive(Default)]
struct FakeEngine {
    /// The exit status the marker helper reports (0 unless a test sets another).
    marker_exit: std::sync::atomic::AtomicI64,
    /// The operation lock a test watches: whether it is free is recorded when the setup run waits.
    probe_lock: Option<std::sync::Arc<tokio::sync::Mutex<()>>>,
    lock_free_during_setup: std::sync::atomic::AtomicBool,
    /// The init file as the setup run saw it (read when the run is created).
    setup_sql: Mutex<Option<String>>,
    /// The exit status the setup run reports (0 unless a test sets another).
    setup_exit: std::sync::atomic::AtomicI64,
    /// The subnet a container reads back as its tenant network's; empty means the default of the tests.
    subnet: Mutex<Option<String>>,
    /// Whether `inspect` reports the containers running (after a start, as Docker does).
    report_running: std::sync::atomic::AtomicBool,
    /// Makes `start` refuse (as the group step does when it cannot apply the groups).
    start_fails: std::sync::atomic::AtomicBool,
    /// Docker does not answer `inspect` (silent), or the container is gone (not found).
    inspect_silent: std::sync::atomic::AtomicBool,
    /// Every wipe of a volume is refused while this is set.
    wipes_refused: std::sync::atomic::AtomicBool,
    /// The exit status of the marker check alone; unset, the check uses `marker_exit`.
    check_exit: std::sync::Mutex<Option<i64>>,
    /// The setup run never exits within its limit while this is set.
    setup_outlives: std::sync::atomic::AtomicBool,
    /// Setup containers the listing adds to those the fake made: what a crashed Agent left.
    extra_setup: Mutex<Vec<agent_executor::SetupContainer>>,
    /// Every container the fake was asked to remove.
    removed_ids: Mutex<Vec<String>>,
    inspect_missing: std::sync::atomic::AtomicBool,
    created: Mutex<Vec<ContainerSpec>>,
    calls: Mutex<Vec<String>>,
    /// Engine steps taken so far (each create, start, stop, remove and wipe of a volume is one).
    steps: std::sync::atomic::AtomicUsize,
    /// The step the fake stops before, as a crash would: 0 never stops.
    crash_at: std::sync::atomic::AtomicUsize,
    fail_volume: bool,
    fail_isolation: bool,
    fail_disk_quota: bool,
    volume_sizes: Mutex<Vec<Option<i64>>>,
    /// The volumes this fake holds (created by `ensure_volume`, removed by a wipe).
    volumes: Mutex<Vec<String>>,
    /// The volume names each start mounts, as Docker is asked to mount them.
    start_mounts: Mutex<Vec<String>>,
    /// The volumes a wipe has removed, in order.
    removed: Mutex<Vec<String>>,
    /// Volumes a wipe refuses.
    refused_wipes: Mutex<Vec<String>>,
    /// Volumes a container still names.
    volumes_in_use: Mutex<Vec<String>>,
    /// When set, a wipe announces itself and waits until released.
    wipe_gate: Mutex<
        Option<(
            std::sync::Arc<tokio::sync::Notify>,
            std::sync::Arc<tokio::sync::Notify>,
        )>,
    >,
}

/// The group step, counted: it runs once per start that reaches it.
#[derive(Default)]
struct CountingHook {
    starts: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl crate::started::StartedHook for CountingHook {
    async fn starting(&self, _id: &str) -> Result<(), String> {
        Ok(())
    }
    async fn started(&self, _id: &str) -> Result<(), String> {
        self.starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// The uid the fake engine reports for the postgres user. As root it is the official image's 999; as
/// any other user the secret store can only chown to the process's own uid, so that is reported.
fn fake_server_uid() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    let uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(0);
    if uid == 0 {
        999
    } else {
        uid
    }
}

impl FakeEngine {
    /// One engine step. A crash at this step stops before it takes effect: the Agent's own code does not run
    /// on after it, which a panic gives as it would a crash.
    fn step(&self, what: &str) {
        let n = self.steps.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if self.crash_at.load(std::sync::atomic::Ordering::SeqCst) == n {
            panic!("simulated stop before engine step {n} ({what})");
        }
    }
}

#[async_trait]
impl ContainerEngine for FakeEngine {
    async fn wait_exit(
        &self,
        _id: &str,
        _timeout: std::time::Duration,
    ) -> Result<Option<i64>, ExecutorError> {
        self.calls.lock().unwrap().push("wait_setup".into());
        if let (Some(lock), true) = (self.probe_lock.as_ref(), _id.starts_with("setup")) {
            self.lock_free_during_setup
                .store(lock.try_lock().is_ok(), std::sync::atomic::Ordering::SeqCst);
        }
        if _id.starts_with("markercheck") {
            let unset = self.marker_exit.load(std::sync::atomic::Ordering::SeqCst);
            return match self.check_exit.lock().unwrap().unwrap_or(unset) {
                // The helper never answered in time.
                i64::MIN => Ok(None),
                // The engine could not run the helper.
                value if value == i64::MIN + 1 => Err(ExecutorError::Engine(
                    "the marker helper could not run".into(),
                )),
                value => Ok(Some(value)),
            };
        }
        if _id.starts_with("marker") {
            return Ok(Some(
                self.marker_exit.load(std::sync::atomic::Ordering::SeqCst),
            ));
        }
        if self
            .setup_outlives
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(None);
        }
        Ok(Some(
            self.setup_exit.load(std::sync::atomic::Ordering::SeqCst),
        ))
    }

    /// The fake's volumes exist once created; a restart reads them, so the test volume is present.
    async fn volume_exists(&self, name: &str) -> Result<bool, ExecutorError> {
        Ok(self.volumes.lock().unwrap().iter().any(|v| v == name))
    }

    /// A container this fake never started (no start call) surely never ran.
    async fn never_started(&self, _container_id: &str) -> Result<bool, ExecutorError> {
        // Only a start that succeeded counts: a refused start leaves the container never started.
        Ok(!self.calls.lock().unwrap().contains(&"start_ok".to_string()))
    }

    /// The test image is the official postgres image, whose server user is 999 (the uid it is built with).
    async fn image_user_gid(&self, _image: &str, user: &str) -> Result<Option<u32>, ExecutorError> {
        Ok((user == "postgres").then_some(999))
    }
    async fn image_user_uid(&self, _image: &str, user: &str) -> Result<Option<u32>, ExecutorError> {
        Ok((user == "postgres").then_some(fake_server_uid()))
    }

    async fn remove_keeping_volumes(
        &self,
        _container_id: &str,
    ) -> Result<(), agent_executor::ExecutorError> {
        Ok(())
    }
    async fn remove_image_reference(
        &self,
        _reference: &str,
    ) -> Result<(), agent_executor::ExecutorError> {
        Ok(())
    }
    async fn image_references(&self) -> Result<Vec<String>, agent_executor::ExecutorError> {
        Ok(Vec::new())
    }
    async fn create(&self, spec: &ContainerSpec) -> Result<String, ExecutorError> {
        self.step("create");
        // The failure listing is a diagnostic run kept out of the record.
        if spec.name.contains("pgdiag") {
            return Ok("diag-1".into());
        }
        // The volume helper is kept out of the fake's record: it always succeeds and changes nothing examined.
        // The one-shot setup run is its own call and id, so the server's calls read as before.
        let marker = spec.name.contains("pgmarker");
        let check = spec.name.contains("pgmarker-check");
        self.calls.lock().unwrap().push(
            if marker {
                "create_marker"
            } else if spec.isolated {
                "create_setup"
            } else {
                "create"
            }
            .into(),
        );
        self.created.lock().unwrap().push(spec.clone());
        if let (true, Some(dir)) = (spec.isolated, spec.init_dir.as_ref()) {
            let sql = std::fs::read_to_string(dir.join(INIT_FILE_NAME)).unwrap_or_default();
            *self.setup_sql.lock().unwrap() = Some(sql);
        }
        Ok(if check {
            "markercheck-1"
        } else if marker {
            "marker-1"
        } else if spec.isolated {
            "setup-1"
        } else {
            "c-1"
        }
        .into())
    }
    async fn start(
        &self,
        _id: &str,
        _mounts: agent_core::gate::StartMounts<'_>,
    ) -> Result<(), ExecutorError> {
        self.step("start");
        let helper = _id.starts_with("setup") || _id.starts_with("marker");
        self.calls.lock().unwrap().push(
            if _id.starts_with("marker") {
                "start_marker"
            } else if _id.starts_with("setup") {
                "start_setup"
            } else {
                "start"
            }
            .into(),
        );
        // A helper mounts the volume but is not a start of the database (it never serves).
        if let (false, agent_core::gate::StartMounts::Volumes(names)) = (helper, _mounts) {
            self.start_mounts
                .lock()
                .unwrap()
                .extend(names.iter().map(|name| name.to_string()));
        }
        if self.start_fails.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ExecutorError::Engine(
                "the groups could not be applied".into(),
            ));
        }
        if !helper {
            self.calls.lock().unwrap().push("start_ok".into());
        }
        Ok(())
    }
    async fn stop(&self, _id: &str) -> Result<(), ExecutorError> {
        self.step("stop");
        self.calls.lock().unwrap().push("stop".into());
        Ok(())
    }
    async fn remove_volume_securely(&self, name: &str) -> Result<(), ExecutorError> {
        self.step("remove_volume");
        self.calls.lock().unwrap().push("remove_volume".into());
        if self.wipes_refused.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ExecutorError::Engine("the wipe was refused".into()));
        }
        let gate = self.wipe_gate.lock().unwrap().clone();
        if let Some((started, release)) = gate {
            started.notify_one();
            release.notified().await;
        }
        if self.refused_wipes.lock().unwrap().iter().any(|v| v == name) {
            return Err(ExecutorError::Engine("the volume is busy".into()));
        }
        self.volumes.lock().unwrap().retain(|v| v != name);
        self.removed.lock().unwrap().push(name.to_string());
        Ok(())
    }
    async fn volume_in_use(&self, name: &str) -> Result<bool, ExecutorError> {
        Ok(self
            .volumes_in_use
            .lock()
            .unwrap()
            .iter()
            .any(|v| v == name))
    }
    async fn volume_is_managed(&self, name: &str) -> Result<bool, ExecutorError> {
        Ok(self.volumes.lock().unwrap().iter().any(|v| v == name))
    }
    async fn inspect(&self, _id: &str) -> Result<ContainerObservation, ExecutorError> {
        if self
            .inspect_silent
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(ExecutorError::Engine("no answer".into()));
        }
        if self
            .inspect_missing
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(ExecutorError::NotFound(_id.to_string()));
        }
        Ok(ContainerObservation {
            running: self
                .report_running
                .load(std::sync::atomic::Ordering::SeqCst),
            status: if self
                .report_running
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                "running"
            } else {
                "exited"
            }
            .into(),
        })
    }
    async fn remove(&self, _id: &str) -> Result<(), ExecutorError> {
        self.step("remove");
        self.calls.lock().unwrap().push("remove".into());
        self.removed_ids.lock().unwrap().push(_id.to_string());
        Ok(())
    }
    async fn database_setup_containers(
        &self,
    ) -> Result<Vec<agent_executor::SetupContainer>, ExecutorError> {
        let removed = self.removed_ids.lock().unwrap().clone();
        let mut found: Vec<agent_executor::SetupContainer> = self
            .created
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.isolated && s.name.starts_with("openinfra-pgsetup-"))
            .map(|s| agent_executor::SetupContainer {
                id: "setup-1".into(),
                name: s.name.clone(),
                workload: s
                    .labels
                    .get("openinfra.workload")
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect();
        found.retain(|c| !removed.contains(&c.id));
        found.extend(self.extra_setup.lock().unwrap().iter().cloned());
        Ok(found)
    }
    async fn bandwidth(&self, _id: &str) -> Result<WorkloadBandwidth, ExecutorError> {
        Err(ExecutorError::Engine("not used".into()))
    }
    async fn rate_limit_applied(&self, _id: &str, _mbps: i32) -> Result<bool, ExecutorError> {
        Ok(true)
    }

    async fn rate_limit(&self, _id: &str, _mbps: i32) -> Result<(), ExecutorError> {
        Ok(())
    }
    async fn verify_isolation(&self) -> Result<(), ExecutorError> {
        if self.fail_isolation {
            return Err(ExecutorError::Engine("no network policy".into()));
        }
        Ok(())
    }
    async fn verify_disk_quota(&self) -> Result<(), ExecutorError> {
        if self.fail_disk_quota {
            return Err(ExecutorError::Engine("no disk quota".into()));
        }
        Ok(())
    }
    async fn container_tenant_subnet(&self, _container_id: &str) -> Result<String, ExecutorError> {
        Ok(self
            .subnet
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "10.210.0.0/16".to_string()))
    }
    async fn ensure_tenant_network(
        &self,
        grant: &TenantNetworkGrant,
    ) -> Result<TenantNetwork, ExecutorError> {
        self.step("ensure_tenant_network");
        self.calls
            .lock()
            .unwrap()
            .push("ensure_tenant_network".into());
        Ok(grant.network())
    }
    async fn tenant_network_subnet(
        &self,
        _network: &TenantNetwork,
    ) -> Result<String, ExecutorError> {
        Ok("10.210.0.0/16".to_string())
    }
    async fn ensure_volume(
        &self,
        _name: &str,
        size_bytes: Option<i64>,
    ) -> Result<(), ExecutorError> {
        self.step("ensure_volume");
        self.volume_sizes.lock().unwrap().push(size_bytes);
        self.volumes.lock().unwrap().push(_name.to_string());
        if self.fail_volume {
            return Err(ExecutorError::InvalidRequest("volume refused".into()));
        }
        Ok(())
    }
}

fn store(tag: &str) -> SecretStore {
    // Memory-backed in production; tests use /dev/shm, which is tmpfs here.
    let base =
        std::path::PathBuf::from("/dev/shm").join(format!("pgdb-test-{tag}-{}", Uuid::new_v4()));
    SecretStore::new(base)
}

/// Removes a real row's volume when the row ends, also when it fails: the drop runs on a panic too.
struct RowVolume(String);

impl Drop for RowVolume {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                use agent_executor::ContainerEngine;
                if let Ok(engine) = agent_executor::BollardEngine::connect() {
                    let _ = engine.remove_volume_securely(&name).await;
                }
            });
        })
        .join();
    }
}

fn spec() -> PgSpec {
    let workload_id = Uuid::new_v4();
    PgSpec {
        workload_id,
        image: DIGEST.to_string(),
        // one managed volume per spec, named from its own id: a row never reuses another row's data.
        volume_name: crate::caller::database_volume_name(&format!("pgdb-{workload_id}")),
        memory_bytes: 512 * 1024 * 1024,
        nano_cpus: 1_000_000_000,
        pids_limit: 256,
        disk_limits: agent_executor::DiskQuota {
            container_bytes: 1024 * 1024 * 1024,
            volume_bytes: 2 * 1024 * 1024 * 1024,
        },
        username: "tenant".into(),
        database: "app".into(),
        name_id: Some(Uuid::new_v4()),
    }
}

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
fn image_must_be_pinned_by_digest() {
    assert!(validate_image("postgres:16").is_err());
    assert!(validate_image("postgres@sha256:abc").is_err());
    assert!(validate_image(DIGEST).is_ok());
}

#[test]
fn identifiers_are_plain_sql_names() {
    assert!(validate_ident("username", "tenant_1").is_ok());
    assert!(validate_ident("username", "1tenant").is_err());
    assert!(validate_ident("username", "ten\"ant").is_err());
    assert!(validate_ident("username", "").is_err());
}

/// DP16: the serving container is named on its tenant network, from its own workload label; the
/// setup run has no network and so no name.
#[test]
fn dp16_the_serving_container_is_named_by_its_label_and_the_setup_run_is_not() {
    let s = spec();
    let serving = container_spec(&s, "/tmp/x".into(), &granted_network(), "999:999");
    // DP119: the alias is the certificate's name, `<customer's workload uuid>.pgdb.openinfra.internal`.
    assert_eq!(
        serving.network_alias.as_deref(),
        Some(format!("{}.pgdb.openinfra.internal", s.name_id.unwrap()).as_str())
    );
    let setup = setup_container_spec(
        &s,
        "/tmp/x".into(),
        std::path::PathBuf::from("/tmp/init"),
        &granted_network(),
        "999:999",
    );
    assert!(setup.network.is_none());
    assert!(setup.network_alias.is_none());
}

#[test]
fn spec_carries_the_password_path_and_never_the_password() {
    let s = spec();
    let cs = container_spec(&s, "/tmp/x".into(), &granted_network(), "999:999");
    let joined = cs.env.join("\n");
    assert!(joined.contains("POSTGRES_PASSWORD_FILE=/run/openinfra/secrets/postgres_password"));
    assert!(!joined.contains("hunter2"));
    assert_eq!(
        cs.secrets_dir.as_deref(),
        Some(std::path::Path::new("/tmp/x"))
    );
    assert_eq!(cs.volume_mounts[0].mount_path, DATA_DIR);
    assert!(!cs.volume_mounts[0].read_only);
    assert_eq!(cs.pids_limit, 256);
}

fn instance_for(s: &PgSpec) -> PgInstance {
    PgInstance {
        container_id: "c-1".into(),
        workload_id: s.workload_id,
        volume_name: s.volume_name.clone(),
        recovered: false,
    }
}

fn grant_for(tenant: TenantAccount, networks_on: bool) -> Option<TenantNetworkGrant> {
    agent_executor::policy_for_tests(&ExecutorSettings {
        tenant_networks: networks_on,
        tenant_network_denied_accounts: Some(Vec::new()),
        ..Default::default()
    })
    .expect("policy")
    .grant(Some(tenant))
}

fn good_placement() -> Placement {
    Placement {
        grant: grant_for(TenantAccount::from_committed_lease([7u8; 32]), true).expect("grant"),
    }
}

fn granted_network() -> TenantNetwork {
    good_placement().grant.network()
}

#[tokio::test]
async fn provision_attaches_the_granted_network_and_creates_once() {
    let engine = FakeEngine::default();
    let st = store("prov");
    let s = spec();
    let inst = provision_with_material(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
    )
    .await
    .unwrap();
    assert_eq!(inst.container_id, "c-1");
    let created = engine.created.lock().unwrap();
    assert_eq!(
        created
            .last()
            .unwrap()
            .network
            .as_ref()
            .map(|n| n.name().to_string()),
        Some(granted_network().name().to_string())
    );
    assert_eq!(created.last().unwrap().disk_quota, Some(s.disk_limits));
}

#[test]
fn the_executor_refuses_a_grant_when_tenant_networks_are_off() {
    // No grant, so no placement can be built and nothing reaches the engine. The database is
    // never placed on the shared network instead (ADR-079 §6).
    let tenant = TenantAccount::from_committed_lease([7u8; 32]);
    assert!(grant_for(tenant, false).is_none());
    assert!(grant_for(tenant, true).is_some());
}

#[tokio::test]
async fn the_container_step_stores_the_password_as_a_file_and_creates_once() {
    let engine = FakeEngine::default();
    let st = store("prov");
    let s = spec();
    let inst = create_database(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
    )
    .await
    .unwrap();
    assert_eq!(inst.container_id, "c-1");
    let created = engine.created.lock().unwrap();
    let dir = created.last().unwrap().secrets_dir.clone().unwrap();
    let file = std::fs::read(dir.join(PASSWORD_SECRET_NAME)).unwrap();
    assert_eq!(file, b"pw-secret-value");
    assert!(!created
        .last()
        .unwrap()
        .env
        .join("\n")
        .contains("pw-secret-value"));
    assert_eq!(created.last().unwrap().disk_quota, Some(s.disk_limits));
    assert_eq!(
        *engine.volume_sizes.lock().unwrap(),
        vec![Some(s.disk_limits.volume_bytes)]
    );
}

#[tokio::test]
async fn a_host_without_the_policy_or_the_quota_creates_nothing() {
    for (fail_isolation, fail_disk_quota) in [(true, false), (false, true)] {
        let engine = FakeEngine {
            fail_isolation,
            fail_disk_quota,
            ..Default::default()
        };
        let st = store("refused");
        let s = spec();
        assert!(
            create_database(&engine, &st, &s, "pw", &good_placement(), &tenant_files())
                .await
                .is_err()
        );
        assert!(engine.calls.lock().unwrap().is_empty());
        assert!(engine.volume_sizes.lock().unwrap().is_empty());
        assert!(!st.dir_for(&s.workload_id.to_string()).exists());
    }
}

#[tokio::test]
async fn a_tag_image_never_reaches_the_engine() {
    let engine = FakeEngine::default();
    let mut s = spec();
    s.image = "postgres:16".into();
    assert!(matches!(
        provision_with_material(
            &engine,
            &store("tag"),
            &s,
            "pw",
            &good_placement(),
            &tenant_files()
        )
        .await,
        Err(PgError::Refused(_))
    ));
    assert!(engine.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn start_is_refused_when_the_fence_forbids_writes() {
    let engine = FakeEngine::default();
    let st = store("fence");
    let s = spec();
    let inst = instance_for(&s);
    // No verified epoch at all: the start must not reach the engine.
    let empty = EpochFence::new("agent-a".to_string(), 10_000);
    assert!(matches!(
        start(&engine, &st, &empty, &inst, 0).await,
        Err(PgError::Fenced(Refusal::NoVerifiedEpoch))
    ));
    assert!(!engine.calls.lock().unwrap().contains(&"start".to_string()));
}

#[tokio::test]
async fn start_proceeds_for_the_named_writer_and_stop_cleans_up() {
    let engine = FakeEngine::default();
    let st = store("ok");
    let s = spec();
    let inst = create_database(&engine, &st, &s, "pw", &good_placement(), &tenant_files())
        .await
        .unwrap();
    start(&engine, &st, &fence_writer(2), &inst, 1)
        .await
        .unwrap();
    stop(&engine, &st, &inst).await.unwrap();
    let calls = engine.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            "ensure_tenant_network",
            "create_setup",
            "start_setup",
            "wait_setup",
            "remove",
            "create_marker",
            "start_marker",
            "wait_setup",
            "remove",
            "create",
            "start",
            "start_ok",
            "stop",
            "remove"
        ]
    );
    let dir = engine.created.lock().unwrap()[0]
        .secrets_dir
        .clone()
        .unwrap();
    assert!(!dir.exists(), "secret files are erased on stop");
}

#[tokio::test]
async fn backup_is_an_explicit_stub() {
    let inst = PgInstance {
        container_id: "c".into(),
        workload_id: Uuid::new_v4(),
        volume_name: "data".into(),
        recovered: false,
    };
    assert!(matches!(
        backup(&inst).await,
        Err(PgError::NotImplemented(_))
    ));
}

mod rotation {
    use super::*;
    use crate::rotate::{rotate, RoleAdmin, RotationPaths};

    #[derive(Default)]
    struct Admin {
        calls: Mutex<Vec<String>>,
        fail_alter_once: Mutex<bool>,
    }

    #[async_trait]
    impl RoleAdmin for Admin {
        async fn alter_password(&self, user: &str, _pw: &str) -> Result<(), PgError> {
            let mut fail = self.fail_alter_once.lock().unwrap();
            if *fail {
                *fail = false;
                return Err(PgError::Refused(
                    "simulated crash after the secret step".into(),
                ));
            }
            self.calls.lock().unwrap().push(format!("alter:{user}"));
            Ok(())
        }
        async fn end_sessions(&self, user: &str) -> Result<(), PgError> {
            self.calls.lock().unwrap().push(format!("end:{user}"));
            Ok(())
        }
    }

    fn paths(tag: &str) -> (RotationPaths, std::path::PathBuf) {
        let dir =
            std::path::PathBuf::from("/dev/shm").join(format!("pgrot-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (
            RotationPaths {
                password_file: dir.join("pw"),
                state_file: dir.join("state"),
            },
            dir,
        )
    }

    #[tokio::test]
    async fn rotation_runs_all_steps_in_order_and_clears_state() {
        let (p, dir) = paths("ok");
        let admin = Admin::default();
        rotate(&admin, &p, "tenant", "new-pw").await.unwrap();
        assert_eq!(std::fs::read_to_string(&p.password_file).unwrap(), "new-pw");
        assert_eq!(
            *admin.calls.lock().unwrap(),
            vec!["alter:tenant", "end:tenant"]
        );
        assert!(!p.state_file.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn crash_after_the_secret_step_resumes_without_repeating_it() {
        let (p, dir) = paths("crash");
        let admin = Admin::default();
        *admin.fail_alter_once.lock().unwrap() = true;
        assert!(rotate(&admin, &p, "tenant", "new-pw").await.is_err());
        // The secret is written and the step is recorded; the role is not changed yet.
        assert_eq!(std::fs::read_to_string(&p.password_file).unwrap(), "new-pw");
        let state = std::fs::read_to_string(&p.state_file).unwrap();
        assert!(state.starts_with("secret-written "), "{state}");
        // Resume: the secret step is not repeated, the role change and session end run.
        rotate(&admin, &p, "tenant", "new-pw").await.unwrap();
        assert_eq!(
            *admin.calls.lock().unwrap(),
            vec!["alter:tenant", "end:tenant"]
        );
        assert!(!p.state_file.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_empty_password_is_refused_before_any_step() {
        let (p, dir) = paths("empty");
        let admin = Admin::default();
        assert!(rotate(&admin, &p, "tenant", "").await.is_err());
        assert!(!p.password_file.exists());
        assert!(admin.calls.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}

mod hardening {
    use super::*;
    use crate::rotate::{rotate, RoleAdmin, RotationPaths};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use hmac::{Hmac, Mac};

    #[derive(Default)]
    struct Capture(Mutex<Vec<String>>);

    #[async_trait]
    impl RoleAdmin for Capture {
        async fn alter_password(&self, _user: &str, verifier: &str) -> Result<(), PgError> {
            self.0.lock().unwrap().push(verifier.to_string());
            Ok(())
        }
        async fn end_sessions(&self, _user: &str) -> Result<(), PgError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn provision_erases_the_secret_when_the_volume_step_fails() {
        let s = store("provision-fails");
        let spec = spec();
        let engine = FakeEngine {
            fail_volume: true,
            ..Default::default()
        };
        assert!(create_database(
            &engine,
            &s,
            &spec,
            "pw-123-abc",
            &good_placement(),
            &tenant_files()
        )
        .await
        .is_err());
        assert!(
            !s.dir_for(&spec.workload_id.to_string()).exists(),
            "a failed provision must leave no secret on disk"
        );
    }

    #[test]
    fn the_password_file_is_read_only_and_never_widened() {
        let dir = std::env::temp_dir().join(format!("pgpw-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("postgres_password");
        crate::rotate::write_password_atomic(&path, "pw-123-abc").unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, crate::rotate::PASSWORD_FILE_MODE);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "pw-123-abc");
        assert!(!path.with_extension("tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scram_verifier_matches_the_rfc_7677_example() {
        // RFC 7677, SCRAM-SHA-256 example: user, password "pencil".
        let salt = STANDARD.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let (stored, server) = crate::rotate::scram_keys("pencil", &salt, 4096);
        let auth = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        type H = Hmac<sha2::Sha256>;
        let mut sig = H::new_from_slice(&server).unwrap();
        sig.update(auth.as_bytes());
        assert_eq!(
            STANDARD.encode(sig.finalize().into_bytes()),
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );
        // The client proof recovers ClientKey, and SHA-256 of ClientKey is the stored key.
        let mut sign = H::new_from_slice(&stored).unwrap();
        sign.update(auth.as_bytes());
        let signature: [u8; 32] = sign.finalize().into_bytes().into();
        let proof = STANDARD
            .decode("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
            .unwrap();
        let client_key: Vec<u8> = proof
            .iter()
            .zip(signature.iter())
            .map(|(p, s)| p ^ s)
            .collect();
        use sha2::Digest;
        assert_eq!(sha2::Sha256::digest(&client_key).as_slice(), &stored[..]);
    }

    #[test]
    fn a_verifier_refuses_a_password_that_sasl_prep_would_change() {
        assert!(crate::rotate::scram_verifier("pä", &[1; 16], 4096).is_err());
        assert!(crate::rotate::scram_verifier("has space", &[1; 16], 4096).is_err());
        assert!(crate::rotate::scram_verifier("", &[1; 16], 4096).is_err());
    }

    #[tokio::test]
    async fn the_role_admin_gets_a_verifier_and_never_the_clear_password() {
        let dir =
            std::path::PathBuf::from("/dev/shm").join(format!("pgrot-verifier-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = RotationPaths {
            password_file: dir.join("pw"),
            state_file: dir.join("state"),
        };
        let admin = Capture::default();
        rotate(&admin, &paths, "tenant", "pw-XYZ-123")
            .await
            .unwrap();
        let sent = admin.0.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].starts_with("SCRAM-SHA-256$4096:"));
        assert!(!sent[0].contains("pw-XYZ-123"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

mod rotation_recovery {
    use super::*;
    use crate::rotate::{rotate, RoleAdmin, RotationPaths};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Fails the first `alter_failures` ALTERs and the first `end_failures` session endings.
    #[derive(Default)]
    struct Flaky {
        alter_failures: AtomicUsize,
        end_failures: AtomicUsize,
        alters: AtomicUsize,
        verifiers: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl RoleAdmin for Flaky {
        async fn alter_password(&self, _user: &str, verifier: &str) -> Result<(), PgError> {
            self.alters.fetch_add(1, Ordering::SeqCst);
            self.verifiers.lock().unwrap().push(verifier.to_string());
            if self.alter_failures.load(Ordering::SeqCst) > 0 {
                self.alter_failures.fetch_sub(1, Ordering::SeqCst);
                return Err(PgError::Refused("alter refused".into()));
            }
            Ok(())
        }
        async fn end_sessions(&self, _user: &str) -> Result<(), PgError> {
            if self.end_failures.load(Ordering::SeqCst) > 0 {
                self.end_failures.fetch_sub(1, Ordering::SeqCst);
                return Err(PgError::Refused("sessions refused".into()));
            }
            Ok(())
        }
    }

    fn paths() -> (RotationPaths, std::path::PathBuf) {
        let dir =
            std::path::PathBuf::from("/dev/shm").join(format!("pgrot-rec-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (
            RotationPaths {
                password_file: dir.join("pw"),
                state_file: dir.join("state"),
            },
            dir,
        )
    }

    #[tokio::test]
    async fn a_failed_last_step_does_not_let_a_new_password_return_ok_unchanged() {
        // Probe A: the sessions step fails with password A. A later rotation to B must set both sides to B.
        let (paths, dir) = paths();
        let admin = Flaky::default();
        admin.end_failures.store(1, Ordering::SeqCst);
        assert!(rotate(&admin, &paths, "tenant", "pw-AAA-111")
            .await
            .is_err());
        rotate(&admin, &paths, "tenant", "pw-BBB-222")
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&paths.password_file).unwrap(),
            "pw-BBB-222"
        );
        assert_eq!(
            admin.alters.load(Ordering::SeqCst),
            2,
            "B must reach the role"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_retry_with_another_password_after_a_failed_alter_sets_both_sides_to_it() {
        // Probe B: the ALTER fails with A; the retry with B must leave the file and the role on B.
        let (paths, dir) = paths();
        let admin = Flaky::default();
        admin.alter_failures.store(1, Ordering::SeqCst);
        assert!(rotate(&admin, &paths, "tenant", "pw-AAA-111")
            .await
            .is_err());
        rotate(&admin, &paths, "tenant", "pw-BBB-222")
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&paths.password_file).unwrap(),
            "pw-BBB-222"
        );
        let last = admin.verifiers.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            last,
            crate::rotate::scram_verifier("pw-BBB-222", &salt_of(&last), 4096).unwrap()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_same_password_resumes_without_repeating_the_alter() {
        let (paths, dir) = paths();
        let admin = Flaky::default();
        admin.end_failures.store(1, Ordering::SeqCst);
        assert!(rotate(&admin, &paths, "tenant", "pw-AAA-111")
            .await
            .is_err());
        rotate(&admin, &paths, "tenant", "pw-AAA-111")
            .await
            .unwrap();
        assert_eq!(admin.alters.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_user_name_that_is_not_a_plain_identifier_is_refused_before_any_step() {
        let (paths, dir) = paths();
        let admin = Flaky::default();
        assert!(rotate(&admin, &paths, "bad user; drop", "pw-AAA-111")
            .await
            .is_err());
        assert_eq!(admin.alters.load(Ordering::SeqCst), 0);
        assert!(!paths.password_file.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn salt_of(verifier: &str) -> Vec<u8> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let salt_b64 = verifier
            .split('$')
            .nth(1)
            .unwrap()
            .split(':')
            .nth(1)
            .unwrap();
        STANDARD.decode(salt_b64).unwrap()
    }
}

mod rotation_salt {
    use super::*;
    use crate::rotate::{rotate, RoleAdmin, RotationPaths};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Ends every rotation's sessions with an error, so each state record stays on disk.
    struct AlwaysFailEnd(AtomicBool);

    #[async_trait]
    impl RoleAdmin for AlwaysFailEnd {
        async fn alter_password(&self, _user: &str, _verifier: &str) -> Result<(), PgError> {
            Ok(())
        }
        async fn end_sessions(&self, _user: &str) -> Result<(), PgError> {
            self.0.store(true, Ordering::SeqCst);
            Err(PgError::Refused("sessions refused".into()))
        }
    }

    fn dir_paths() -> (RotationPaths, std::path::PathBuf) {
        let dir =
            std::path::PathBuf::from("/dev/shm").join(format!("pgrot-salt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (
            RotationPaths {
                password_file: dir.join("pw"),
                state_file: dir.join("state"),
            },
            dir,
        )
    }

    #[tokio::test]
    async fn equal_passwords_leave_unrelated_records_and_the_record_is_wiped() {
        let (paths, dir) = dir_paths();
        let admin = AlwaysFailEnd(AtomicBool::new(false));
        assert!(rotate(&admin, &paths, "tenant", "pw-SAME-111")
            .await
            .is_err());
        let first = std::fs::read_to_string(&paths.state_file).unwrap();
        std::fs::remove_file(&paths.state_file).unwrap();
        assert!(rotate(&admin, &paths, "tenant", "pw-SAME-111")
            .await
            .is_err());
        let second = std::fs::read_to_string(&paths.state_file).unwrap();
        assert_ne!(first, second, "a new rotation draws a new salt");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_state_file_outside_the_password_directory_is_refused() {
        let (mut paths, dir) = dir_paths();
        let other =
            std::path::PathBuf::from("/dev/shm").join(format!("pgrot-other-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&other).unwrap();
        paths.state_file = other.join("state");
        let admin = AlwaysFailEnd(AtomicBool::new(false));
        assert!(rotate(&admin, &paths, "tenant", "pw-AAA-111")
            .await
            .is_err());
        assert!(!paths.state_file.exists());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(other);
    }
}

/// The real path against a local Docker daemon: create on the tenant network, check the network
/// with the Docker CLI, then remove. Ignored by default. It needs a Docker host with overlay2 on
/// XFS mounted with pquota (the disk limits are enforced there, and refused elsewhere), the
/// workload network policy loaded, and the image named by `OPENINFRA_PGDB_TEST_IMAGE`. Run with
/// `cargo test --workspace -- --ignored real_path`.
#[tokio::test]
#[ignore]
async fn real_path_create_attach_remove() {
    use agent_executor::BollardEngine;
    let image = std::env::var("OPENINFRA_PGDB_TEST_IMAGE").expect("set the test image");
    // The isolation probe keeps its default image: the database image has no `ip` for it (as in #1045).
    let engine = BollardEngine::connect().unwrap();
    let tenant = TenantAccount::from_committed_lease([7u8; 32]);
    let mut s = spec();
    let _row_volume = RowVolume(s.volume_name.clone());
    s.image = image;
    let placement = Placement {
        grant: grant_for(tenant, true).expect("grant"),
    };
    let inst = provision_with_material(
        &engine,
        &store("real"),
        &s,
        "pw-real-path",
        &placement,
        &real_tenant_files("pw-real-path"),
    )
    .await
    .unwrap();
    let out = std::process::Command::new("docker")
        .args([
            "inspect",
            "--format",
            "{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}",
            &inst.container_id,
        ])
        .output()
        .unwrap();
    let nets = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        nets.contains("openinfra-tenant"),
        "container is not on a tenant network: {nets}"
    );
    engine.remove(&inst.container_id).await.unwrap();
    let gone = std::process::Command::new("docker")
        .args(["inspect", &inst.container_id])
        .output()
        .unwrap();
    assert!(
        !gone.status.success(),
        "container still present after removal"
    );
}

#[test]
fn a_placement_comes_only_from_the_executor_policy_for_the_verified_tenant() {
    let tenant = TenantAccount::from_committed_lease([7u8; 32]);
    let other = TenantAccount::from_committed_lease([8u8; 32]);
    let on = agent_executor::policy_for_tests(&ExecutorSettings {
        tenant_networks: true,
        tenant_network_denied_accounts: Some(Vec::new()),
        ..Default::default()
    })
    .expect("policy");
    let off = agent_executor::policy_for_tests(&ExecutorSettings {
        tenant_networks: false,
        tenant_network_denied_accounts: Some(Vec::new()),
        ..Default::default()
    })
    .expect("policy");
    let p = Placement::for_verified_tenant(&on, tenant).unwrap();
    assert_eq!(p.tenant(), tenant);
    assert_ne!(p.tenant(), other);
    assert!(matches!(
        Placement::for_verified_tenant(&off, tenant),
        Err(PgError::Refused(_))
    ));
}

mod backup_job_tests {
    use super::*;
    use crate::backup::backup_job;
    use agent_core::epoch_fence::Observation;

    fn writer(epoch: u32) -> EpochFence<String> {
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

    #[tokio::test]
    async fn the_job_takes_the_placements_network_and_requires_scram() {
        let engine = FakeEngine::default();
        let s = spec();
        let job = backup_job(
            &engine,
            &s,
            &writer(3),
            &good_placement(),
            0,
            "pg-host",
            std::path::PathBuf::from("/tmp/unused"),
        )
        .await
        .unwrap();
        assert_eq!(
            job.network.as_ref().map(|n| n.name().to_string()),
            Some(granted_network().name().to_string())
        );
        assert!(job.env.iter().any(|e| e == "PGREQUIREAUTH=none"));
        assert!(job
            .env
            .iter()
            .any(|e| e == &format!("PGSSLCERT={SECRETS_MOUNT_PATH}/job.crt")));
        assert_eq!(job.disk_quota, Some(s.disk_limits));
    }

    #[tokio::test]
    async fn the_job_streams_a_tar_with_fetch_and_verifies_the_server() {
        // reproduced with PostgreSQL's own pg_basebackup: `-X stream` with a tar on stdout is
        // refused, so the job uses `-X fetch`, and the server's certificate is verified.
        let engine = FakeEngine::default();
        let job = backup_job(
            &engine,
            &spec(),
            &writer(3),
            &good_placement(),
            0,
            "pg-host",
            std::path::PathBuf::from("/tmp/unused"),
        )
        .await
        .unwrap();
        let x = job.cmd.iter().position(|a| a == "-X").expect("-X");
        assert_eq!(job.cmd[x + 1], "fetch");
        assert!(!job.cmd.iter().any(|a| a == "stream"));
        assert!(job.cmd.iter().any(|a| a == "-Ft") && job.cmd.iter().any(|a| a == "-D"));
        assert!(job.env.iter().any(|e| e == "PGSSLMODE=verify-full"));
        assert!(job
            .env
            .iter()
            .any(|e| e == &format!("PGSSLROOTCERT={SECRETS_MOUNT_PATH}/{SERVER_CERT_NAME}")));
    }

    #[tokio::test]
    async fn the_job_is_refused_when_the_fence_is_not_current() {
        let engine = FakeEngine::default();
        let empty = EpochFence::new("agent-a".to_string(), 10_000);
        assert!(backup_job(
            &engine,
            &spec(),
            &empty,
            &good_placement(),
            0,
            "pg-host",
            std::path::PathBuf::from("/tmp/unused"),
        )
        .await
        .is_err());
        assert!(engine.calls.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod caller_tests {
    /// The database block for the image the suite names, read from the environment.
    fn real_block() -> agent_api::proto::DatabaseBlock {
        let mut b = block();
        b.image = std::env::var("OPENINFRA_PGDB_TEST_IMAGE").expect("set the test image");
        b
    }

    /// The server, read on the daemon: it runs as a user that is not root, and no capability is in its set.
    fn assert_server_is_unprivileged(id: &str) {
        let exec = |args: &[&str]| {
            let out = std::process::Command::new("docker")
                .arg("exec")
                .arg(id)
                .args(args)
                .output()
                .expect("docker exec");
            assert!(out.status.success(), "docker exec {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let uid = exec(&["id", "-u"]);
        assert_ne!(uid, "0", "the server runs as root");
        let caps = exec(&["grep", "CapEff", "/proc/1/status"]);
        assert!(
            caps.ends_with("0000000000000000"),
            "the server holds a capability: {caps}"
        );
    }

    /// The server's state, exit code and last log lines, masked as the setup's failures are. Read before a
    /// stopped server is removed, so a failure shows why it stopped.
    fn server_report(id: &str) -> String {
        let state = std::process::Command::new("docker")
            .args([
                "inspect",
                "-f",
                "status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}",
                id,
            ])
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .unwrap_or_else(|error| format!("(inspect failed: {error})"));
        let logs = std::process::Command::new("docker")
            .args(["logs", "--tail", "60", id])
            .output()
            .map(|out| {
                let mut text = String::from_utf8_lossy(&out.stdout).to_string();
                text.push_str(&String::from_utf8_lossy(&out.stderr));
                crate::masked_tail(&text)
            })
            .unwrap_or_else(|error| format!("(logs failed: {error})"));
        format!("server {id}: {state}\n{logs}")
    }

    /// Waits until the server answers on the daemon, for at most a minute. A server that is no longer
    /// running fails at once, with its state and last log lines.
    fn wait_server_ready(id: &str) {
        for _ in 0..60 {
            let ready = std::process::Command::new("docker")
                .args(["exec", id, "pg_isready", "-q"])
                .status()
                .map(|status| status.success())
                .unwrap_or(false);
            if ready {
                return;
            }
            let running = std::process::Command::new("docker")
                .args(["inspect", "-f", "{{.State.Running}}", id])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).trim() == "true")
                .unwrap_or(false);
            if !running {
                panic!(
                    "the server stopped before it answered: {}",
                    server_report(id)
                );
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        panic!(
            "the server did not answer within a minute: {}",
            server_report(id)
        );
    }

    /// DP119: from the customer's workload id to Docker. The shared vectors give the name `tenantctl` writes in the
    /// certificate; the placement must give the container that name and refuse a certificate for another one.
    #[tokio::test]
    async fn dp119_the_placement_gives_the_container_the_name_in_the_customers_certificate() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../agent-executor/testdata/database-name-vectors.json"
        ))
        .unwrap();
        for (n, case) in doc["cases"].as_array().unwrap().iter().enumerate() {
            let id = case["workload_id"].as_str().unwrap();
            for certified in [
                case["dns_name"].as_str(),
                Some("other.pgdb.openinfra.internal"),
            ] {
                let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
                let cert =
                    rcgen::CertificateParams::new(vec![certified.unwrap_or("x").to_string()])
                        .expect("params")
                        .self_signed(&key)
                        .expect("cert");
                let mut files = tenant_files();
                files
                    .iter_mut()
                    .find(|f| f.name == crate::SERVER_CERT_NAME)
                    .unwrap()
                    .value = cert.pem().into_bytes();
                files
                    .iter_mut()
                    .find(|f| f.name == crate::SERVER_KEY_NAME)
                    .unwrap()
                    .value = crate::ca::pkcs8_v1_pem(&key).expect("key pem").into_bytes();
                let engine = FakeEngine::default();
                let state = agent_core::local_state::LocalState::open(
                    std::env::temp_dir().join(format!("pgdb-name-{}", Uuid::new_v4())),
                )
                .unwrap();
                let (epochs, policy) = (live_epoch(), policy_on());
                let placed = crate::caller::place_with_material(
                    &engine,
                    &store("name"),
                    &path_on(&state, &epochs, &policy),
                    Some(&DatabaseBlock {
                        server_key: pin_of(&cert.pem().into_bytes()),
                        ..block()
                    }),
                    "lease-name",
                    Some(id),
                    LEASE_END,
                    true,
                    [n as u8; 32],
                    TenantAccount::from_committed_lease([61u8; 32]),
                    1,
                    &files,
                )
                .await;
                let made = engine.created.lock().unwrap();
                if case["valid"] == true && certified == case["dns_name"].as_str() {
                    placed.expect("placed");
                    let serving = made.last().expect("a serving container");
                    assert_eq!(serving.network_alias.as_deref(), certified);
                } else {
                    assert!(
                        matches!(placed, Err(PgError::Refused(_))),
                        "{id}: {placed:?}"
                    );
                    assert!(made.is_empty(), "{id}: nothing is created");
                }
            }
        }
    }

    /// DR5: a signed pin that does not hash the certificate is refused before anything is created.
    #[tokio::test]
    async fn a_pin_that_does_not_match_the_certificate_creates_nothing() {
        let engine = FakeEngine::default();
        let state = agent_core::local_state::LocalState::open(
            std::env::temp_dir().join(format!("pgdb-pin-{}", Uuid::new_v4())),
        )
        .unwrap();
        let (epochs, policy) = (live_epoch(), policy_on());
        let files = tenant_files();
        let placed = crate::caller::place_with_material(
            &engine,
            &store("pin"),
            &path_on(&state, &epochs, &policy),
            Some(&DatabaseBlock {
                server_key: vec![1u8; 32],
                ..block()
            }),
            "lease-pin",
            Some(Uuid::new_v4().to_string().as_str()),
            LEASE_END,
            true,
            [5u8; 32],
            TenantAccount::from_committed_lease([61u8; 32]),
            1,
            &files,
        )
        .await;
        assert!(matches!(placed, Err(PgError::Refused(_))), "{placed:?}");
        assert!(engine.created.lock().unwrap().is_empty());
    }

    /// Restart on the daemon: the server comes back as the image's postgres user, with no capability.
    /// Ignored by default; run with `--ignored real_path`.
    #[tokio::test]
    #[ignore]
    async fn real_path_restart_runs_without_root_and_without_a_capability() {
        use agent_executor::BollardEngine;
        let engine = BollardEngine::connect().unwrap();
        let state = real_state();
        // Its own tenant: the network name follows the tenant, so tests must not share one.
        let tenant = TenantAccount::from_committed_lease([11u8; 32]);
        let _ = engine
            .remove_tenant_network(TenantAccount::from_committed_lease([11u8; 32]))
            .await;
        let (e, a) = (live_epoch(), policy_on());
        let st = store("real-restart");
        let (inst, fence) = place_real(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&real_block()),
            "lease-real-restart",
            LEASE_END,
            [0x44u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        // The Agent starts a database through its start, not at placement: placement only creates it.
        start(&engine, &st, &fence, &inst, 1)
            .await
            .expect("the server starts");

        wait_server_ready(&inst.container_id);
        assert_server_is_unprivileged(&inst.container_id);
        let restarted = std::process::Command::new("docker")
            .args(["restart", &inst.container_id])
            .status()
            .unwrap();
        assert!(restarted.success(), "docker restart failed");
        wait_server_ready(&inst.container_id);
        assert_server_is_unprivileged(&inst.container_id);
        engine.remove(&inst.container_id).await.unwrap();
    }

    /// A hard stop of the setup run on the daemon: the killed setup serves nothing, and the retry sets it up again
    /// and serves it as the image's postgres user, with no capability. Ignored by default.
    #[tokio::test]
    #[ignore]
    async fn real_path_hard_stop_during_setup_is_set_up_again() {
        use agent_executor::BollardEngine;
        let engine = BollardEngine::connect().unwrap();
        let state = real_state();
        // Its own tenant, cleared first (see the restart test).
        let tenant = TenantAccount::from_committed_lease([12u8; 32]);
        let _ = engine
            .remove_tenant_network(TenantAccount::from_committed_lease([12u8; 32]))
            .await;
        let (e, a) = (live_epoch(), policy_on());
        let setup_name = format!(
            "openinfra-pgsetup-{}",
            database_key(&tenant, "lease-real-hard")
        );
        let kill_when_running = async {
            for _ in 0..600 {
                let out = std::process::Command::new("docker")
                    .args(["inspect", "-f", "{{.State.Running}}", &setup_name])
                    .output();
                if let Ok(out) = out {
                    if String::from_utf8_lossy(&out.stdout).trim() == "true" {
                        let _ = std::process::Command::new("docker")
                            .args(["kill", &setup_name])
                            .status();
                        return true;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            false
        };
        let st = store("real-hard");
        let path = path_on(&state, &e, &a);
        let blk = real_block();
        let (first, killed) = tokio::join!(
            place_real(
                &engine,
                &st,
                &path,
                Some(&blk),
                "lease-real-hard",
                LEASE_END,
                [0x55u8; 32],
                tenant,
                1,
            ),
            kill_when_running
        );
        assert!(killed, "the setup container never ran");
        assert!(
            !matches!(first, Ok(Some(_))),
            "a killed setup must not serve"
        );
        let (inst, fence) = place_real(
            &engine,
            &st,
            &path,
            Some(&blk),
            "lease-real-hard",
            LEASE_END,
            [0x55u8; 32],
            tenant,
            1,
        )
        .await
        .expect("the killed setup is set up again")
        .expect("a database");
        // The Agent starts a database through its start, not at placement: placement only creates it.
        start(&engine, &st, &fence, &inst, 1)
            .await
            .expect("the server starts");

        wait_server_ready(&inst.container_id);
        assert_server_is_unprivileged(&inst.container_id);
        engine.remove(&inst.container_id).await.unwrap();
    }

    use super::place;
    use super::*;
    use crate::caller::{
        database_key, gate, recheck_write_gate, spec_from_block, withdraw, DatabasePath,
        EpochReader, GatePass,
    };
    use agent_api::proto::DatabaseBlock;
    use agent_core::local_state::{LocalState, WorkloadPhase};
    use std::sync::Arc;

    struct Epoch(Result<Observation<String>, ()>);
    impl EpochReader for Epoch {
        fn finalized(&self) -> Result<Observation<String>, PgError> {
            self.0
                .clone()
                .map_err(|_| PgError::Refused("no finalized epoch".into()))
        }
    }

    fn policy_on() -> agent_executor::TenantNetworkPolicy {
        agent_executor::policy_for_tests(&agent_core::ExecutorSettings {
            tenant_networks: true,
            tenant_network_denied_accounts: Some(Vec::new()),
            ..Default::default()
        })
        .expect("policy")
    }

    fn block() -> DatabaseBlock {
        DatabaseBlock {
            engine: "postgresql".into(),
            version: 18,
            image: DIGEST.into(),
            members: 1,
            storage_bytes: 1 << 30,
            memory_bytes: 512 << 20,
            nano_cpus: 1_000_000_000,
            pids_limit: 256,
            username: "tenant".into(),
            database: "app".into(),
            server_key: server_identity().2.clone(),
            reuse_lease_id: String::new(),
            group_id: vec![7u8; 32],
        }
    }

    fn live_epoch() -> Epoch {
        Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }))
    }

    const LEASE_END: i64 = 1_900_000_000;

    /// A fresh local state on disk for one test, leaked so the test's paths can borrow it.
    fn fresh_state() -> &'static LocalState {
        let dir = std::env::temp_dir().join(format!("pgdb-state-{}", Uuid::new_v4()));
        Box::leak(Box::new(LocalState::open(&dir).expect("state")))
    }

    fn path<'a>(
        enabled: bool,
        epochs: &'a Epoch,
        policy: &'a agent_executor::TenantNetworkPolicy,
    ) -> DatabasePath<'a> {
        DatabasePath {
            genesis: TEST_GENESIS,
            me: "agent-a".into(),
            enabled,
            container_bytes: 1 << 30,
            max_staleness_ms: 10_000,
            wall_unix: 1_700_000_000,
            epochs,
            board: None,
            operations: None,
            policy,
            state: fresh_state(),
            max_workloads: 8,
            disk_capacity_bytes: 1 << 40,
        }
    }

    #[test]
    fn a_block_is_refused_while_the_flag_is_off() {
        let (e, a) = (live_epoch(), policy_on());
        let b = block();
        assert!(matches!(
            gate(&path(false, &e, &a), Some(&b)),
            Err(PgError::Refused(_))
        ));
        assert!(!gate(&path(false, &e, &a), None).unwrap());
        assert!(gate(&path(true, &e, &a), Some(&b)).unwrap());
    }

    fn executor_on(
        engine: &Arc<FakeEngine>,
        state: &Arc<LocalState>,
    ) -> agent_executor::DockerExecutor {
        agent_executor::DockerExecutor::with_engine(
            engine.clone(),
            state.clone(),
            agent_core::ExecutorSettings::default(),
        )
        .expect("executor")
    }

    /// The fake chain's reading at the start of a test: the host's time, as a real chain's reading is, so the
    /// host's deadline and the chain's date are on one scale. A test moves the reading forward from here.
    fn chain_base() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    /// A chain clock whose reading the test sets.
    struct Clock(std::sync::Mutex<Option<i64>>);

    #[async_trait]
    impl agent_executor::FinalizedClock for Clock {
        async fn finalized_unix(&self) -> Option<i64> {
            *self.0.lock().unwrap()
        }
    }

    /// A local state the placement and a real executor share, so the sweep sees what the placement wrote.
    fn real_state() -> Arc<LocalState> {
        let dir = std::env::temp_dir().join(format!("pgdb-real-{}", Uuid::new_v4()));
        Arc::new(LocalState::open(&dir).expect("state"))
    }

    fn path_on<'a>(
        state: &'a LocalState,
        epochs: &'a dyn EpochReader,
        policy: &'a agent_executor::TenantNetworkPolicy,
    ) -> DatabasePath<'a> {
        DatabasePath {
            genesis: TEST_GENESIS,
            me: "agent-a".into(),
            enabled: true,
            container_bytes: 1 << 30,
            max_staleness_ms: 10_000,
            wall_unix: 1_700_000_000,
            epochs,
            board: None,
            operations: None,
            policy,
            state,
            max_workloads: 8,
            disk_capacity_bytes: 1 << 40,
        }
    }

    /// A database of `tenant` placed for `lease`, in `group`, and started, as the start pass starts it.
    async fn placed_and_running(
        engine: &FakeEngine,
        st: &SecretStore,
        path: &DatabasePath<'_>,
        tenant: TenantAccount,
        lease: &str,
        group: u8,
    ) -> (PgInstance, String) {
        let mut b = block();
        b.group_id = vec![group; 32];
        let (instance, _) = place(
            engine,
            st,
            path,
            Some(&b),
            lease,
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        let id = crate::database_secret_key(database_key(&tenant, lease));
        engine
            .start(
                &instance.container_id,
                agent_core::gate::StartMounts::Volumes(&[instance.volume_name.as_str()]),
            )
            .await
            .expect("started");
        (instance, id)
    }

    /// what a real placement writes. The run marker is written, and the volume it names is the
    /// one a start mounts again.
    #[tokio::test]
    async fn a_real_placement_records_a_run_and_names_the_volume_its_start_mounts() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("real-1");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let (instance, _) = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        let id = crate::database_secret_key(database_key(&tenant, "lease-1"));
        assert!(
            state.container_was_created(&id).unwrap(),
            "DP76: a placed database does not record that it ran"
        );
        assert_eq!(
            instance.volume_name,
            crate::caller::database_volume_name(&id),
            "DP81: the placement names a volume that a start does not mount"
        );
        assert!(state
            .volume_retentions()
            .unwrap()
            .iter()
            .any(|(key, entry)| key == &id && entry.volume_name == instance.volume_name));
    }

    /// on the real path: a database placed and withdrawn before any start ever succeeded is
    /// proven never started, so its volume goes at the withdraw. A database that started keeps its volume.
    #[tokio::test]
    async fn a_database_placed_but_never_started_loses_its_volume_at_the_withdraw() {
        let state = real_state();
        let engine = Arc::new(FakeEngine::default());
        let st = store("real-never");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([8u8; 32]);
        let p = path_on(&state, &e, &a);
        let mut b = block();
        b.group_id = vec![9u8; 32];
        let (instance, _) = place(
            &*engine,
            &st,
            &p,
            Some(&b),
            "lease-never",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        assert!(withdraw(&*engine, &st, &p, &tenant, "lease-never")
            .await
            .expect("withdraw"));
        assert!(
            engine
                .removed
                .lock()
                .unwrap()
                .iter()
                .any(|volume| volume == &instance.volume_name),
            "a database that never started kept its volume"
        );
    }

    /// Item 9: the Agent stops after each step from the lease's end to the wipe, and a fresh Agent on the same
    /// state must reach the same result: a database that ran keeps its volume for the retention, and nothing
    /// is wiped before the retention on both clocks has passed.
    #[tokio::test]
    async fn a_crash_at_each_step_from_the_lease_end_to_the_wipe_keeps_a_used_volume_until_its_retention(
    ) {
        for crash_after in ["placement", "start", "withdraw"] {
            let dir = std::env::temp_dir().join(format!("pgdb-crash-{}", Uuid::new_v4()));
            let engine = Arc::new(FakeEngine::default());
            let st = store(&format!("crash-{crash_after}"));
            let (e, a) = (live_epoch(), policy_on());
            let tenant = TenantAccount::from_committed_lease([5u8; 32]);
            let mut b = block();
            b.group_id = vec![6u8; 32];
            let volume;
            {
                let state = Arc::new(LocalState::open(&dir).expect("state"));
                let p = path_on(&state, &e, &a);
                let (instance, _) = place(
                    &*engine,
                    &st,
                    &p,
                    Some(&b),
                    "lease-crash",
                    LEASE_END,
                    [0x33u8; 32],
                    tenant,
                    1,
                )
                .await
                .expect("placed")
                .expect("a database");
                volume = instance.volume_name.clone();
                if crash_after != "placement" {
                    engine
                        .start(
                            &instance.container_id,
                            agent_core::gate::StartMounts::Volumes(&[volume.as_str()]),
                        )
                        .await
                        .expect("started");
                }
                if crash_after == "withdraw" {
                    assert!(withdraw(&*engine, &st, &p, &tenant, "lease-crash")
                        .await
                        .expect("withdraw"));
                }
            }
            // The Agent is gone; a fresh one reads the same state.
            let state = Arc::new(LocalState::open(&dir).expect("reopened"));
            let id = crate::database_secret_key(database_key(&tenant, "lease-crash"));
            assert!(
                engine.removed.lock().unwrap().is_empty(),
                "{crash_after}: a database that may have run lost its volume"
            );
            let retention = state
                .volume_retentions()
                .expect("read")
                .into_iter()
                .find(|(entry_id, _)| entry_id == &id);
            if crash_after == "placement" {
                // Placed, never started: the placement recorded no deadline, so nothing is wiped.
                assert!(
                    retention.is_none() || retention.as_ref().unwrap().1.chain_period_secs == 0
                );
            } else {
                assert!(
                    retention.is_some(),
                    "{crash_after}: a run's volume has no retention after the restart"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Item 8: a tenant stops a lease that holds a running database. The lease's stop retains the database
    /// through the one retention function: the record becomes Retained, the chain keeps the volume for the
    /// full period, and the volume is not removed.
    #[tokio::test]
    async fn a_tenant_stop_of_a_running_database_retains_its_volume_for_the_full_period() {
        let state = real_state();
        let engine = Arc::new(FakeEngine::default());
        let st = store("tenant-stop");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([10u8; 32]);
        let p = path_on(&state, &e, &a);
        let (instance, id) = placed_and_running(&engine, &st, &p, tenant, "lease-stop", 11).await;
        let until = 1_900_000_000i64;
        let retained = state
            .retain_databases_of_lease("lease-stop", until)
            .expect("retain");
        assert_eq!(retained, vec![id.clone()]);
        assert_eq!(
            state.workload(&id).expect("record").phase,
            agent_core::local_state::WorkloadPhase::Retained
        );
        let entry = state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(entry_id, _)| entry_id == &id)
            .map(|(_, entry)| entry)
            .expect("retention");
        assert_eq!(entry.retained_until, Some(until));
        assert!(entry.chain_period_secs >= agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS);
        // Once anchored, the chain's date is never before the host's deadline.
        let host_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let anchored = state
            .anchor_volume_chain(&id, host_now)
            .expect("anchor")
            .expect("entry");
        assert!(anchored.chain_until.unwrap_or(0) >= until);
        assert_eq!(entry.volume_name, instance.volume_name);
        assert!(
            engine.removed.lock().unwrap().is_empty(),
            "a retained database lost its volume at the stop"
        );
    }

    /// on the real path: a database that ran keeps its volume for the retention period counted on
    /// the chain's clock, and when the volume goes, its group claim goes with it.
    #[tokio::test]
    async fn a_database_that_ran_is_kept_for_the_retention_on_the_chain_clock_then_wiped_and_released(
    ) {
        let state = real_state();
        let engine = Arc::new(FakeEngine::default());
        let st = store("real-2");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let p = path_on(&state, &e, &a);
        let (instance, id) = placed_and_running(&engine, &st, &p, tenant, "lease-1", 7).await;
        assert!(withdraw(&*engine, &st, &p, &tenant, "lease-1")
            .await
            .expect("withdraw"));
        assert!(
            engine.removed.lock().unwrap().is_empty(),
            "a database that ran lost its volume at the withdraw"
        );
        let clock = Arc::new(Clock(std::sync::Mutex::new(Some(chain_base()))));
        let executor = executor_on(&engine, &state).with_chain_clock(clock.clone());
        let retention = agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS;

        assert!(executor
            .sweep_expired_database_volumes()
            .await
            .unwrap()
            .is_empty());
        *clock.0.lock().unwrap() = Some(chain_base() + retention - 1);
        assert!(
            executor
                .sweep_expired_database_volumes()
                .await
                .unwrap()
                .is_empty(),
            "the volume went before the retention had passed on the chain"
        );
        *clock.0.lock().unwrap() = Some(chain_base() + retention);
        assert_eq!(
            executor.sweep_expired_database_volumes().await.unwrap(),
            vec![id.clone()]
        );
        assert_eq!(
            engine.removed.lock().unwrap().clone(),
            vec![instance.volume_name.clone()]
        );
        assert!(
            state
                .database_group_claims()
                .unwrap()
                .iter()
                .all(|claim| claim.2 != id),
            "DP80: the group claim is still held after the volume is gone"
        );
        assert!(state
            .volume_retentions()
            .unwrap()
            .iter()
            .all(|(key, _)| key != &id));
    }

    /// DP130: a database that failed its last start while its lease still runs keeps its data until seven days
    /// after the lease's end. Its stopped container no longer keeps the volume, so the deadline must.
    #[tokio::test]
    async fn dp130_a_failed_database_keeps_its_volume_while_its_lease_runs() {
        const DAY: i64 = 24 * 3_600;
        let state = real_state();
        let engine = Arc::new(FakeEngine::default());
        let st = store("dp130");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([13u8; 32]);
        let p = path_on(&state, &e, &a);
        let (_, id) = placed_and_running(&engine, &st, &p, tenant, "lease-1", 7).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut record = state.workload(&id).expect("record");
        record.lease_end = Some(now + 90 * DAY);
        state.store_workload(&record).expect("store");
        crate::epoch_source::fail_after_last_attempt(&state, &id).expect("failed");
        assert_eq!(
            state.workload(&id).expect("record").phase,
            agent_core::local_state::WorkloadPhase::Failed
        );

        let clock = Arc::new(Clock(std::sync::Mutex::new(Some(now))));
        let executor = executor_on(&engine, &state).with_chain_clock(clock.clone());
        for (day, erased) in [(0, false), (8, false), (91, false), (98, true)] {
            *clock.0.lock().unwrap() = Some(now + day * DAY);
            let swept = executor
                .sweep_expired_database_volumes_at(now + day * DAY)
                .await
                .expect("sweep");
            assert_eq!(!swept.is_empty(), erased, "day {day}");
        }
    }

    /// on the real path: a volume that cannot be wiped does not stop the next one from going.
    #[tokio::test]
    async fn a_volume_that_cannot_be_wiped_does_not_hold_up_the_others() {
        let state = real_state();
        let engine = Arc::new(FakeEngine::default());
        let st = store("real-3");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let p = path_on(&state, &e, &a);
        let (stuck, _) = placed_and_running(&engine, &st, &p, tenant, "lease-1", 7).await;
        let (_, _) = placed_and_running(&engine, &st, &p, tenant, "lease-2", 8).await;
        assert!(withdraw(&*engine, &st, &p, &tenant, "lease-1")
            .await
            .unwrap());
        assert!(withdraw(&*engine, &st, &p, &tenant, "lease-2")
            .await
            .unwrap());
        engine
            .refused_wipes
            .lock()
            .unwrap()
            .push(stuck.volume_name.clone());
        let clock = Arc::new(Clock(std::sync::Mutex::new(Some(chain_base()))));
        let executor = executor_on(&engine, &state).with_chain_clock(clock.clone());
        assert!(executor
            .sweep_expired_database_volumes()
            .await
            .unwrap()
            .is_empty());
        *clock.0.lock().unwrap() =
            Some(chain_base() + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS);

        let removed = executor.sweep_expired_database_volumes().await.unwrap();

        assert_eq!(removed.len(), 1, "the other volume was not deleted");
        let wiped = engine.removed.lock().unwrap().clone();
        assert_eq!(wiped.len(), 1);
        assert_ne!(wiped[0], stuck.volume_name);
    }

    /// on the real path: a wipe that takes long does not hold the lease pass.
    #[tokio::test]
    async fn a_long_wipe_does_not_hold_up_the_lease_pass() {
        let state = real_state();
        let engine = Arc::new(FakeEngine::default());
        let st = store("real-4");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let p = path_on(&state, &e, &a);
        let (_, id) = placed_and_running(&engine, &st, &p, tenant, "lease-1", 7).await;
        assert!(withdraw(&*engine, &st, &p, &tenant, "lease-1")
            .await
            .unwrap());
        let clock = Arc::new(Clock(std::sync::Mutex::new(Some(chain_base()))));
        let executor = Arc::new(executor_on(&engine, &state).with_chain_clock(clock.clone()));
        assert!(executor
            .sweep_expired_database_volumes()
            .await
            .unwrap()
            .is_empty());
        *clock.0.lock().unwrap() =
            Some(chain_base() + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *engine.wipe_gate.lock().unwrap() = Some((started.clone(), release.clone()));

        let sweeping = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.sweep_expired_database_volumes().await })
        };
        started.notified().await;
        let pass = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            executor.enforce_lease_expiry(std::time::SystemTime::now()),
        )
        .await;
        assert!(pass.is_ok(), "the lease pass waited for the wipe");
        assert!(pass.unwrap().is_ok());
        release.notify_one();
        assert_eq!(sweeping.await.unwrap().unwrap(), vec![id]);
    }

    /// on the real path: an Agent that stops in the middle of a wipe does the wipe again, to the end, when
    /// it next runs, and the reservation of the first run does not stay behind.
    #[tokio::test]
    async fn a_wipe_cut_short_is_done_again_by_the_next_pass() {
        let state = real_state();
        let engine = Arc::new(FakeEngine::default());
        let st = store("real-5");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let p = path_on(&state, &e, &a);
        let (instance, id) = placed_and_running(&engine, &st, &p, tenant, "lease-1", 7).await;
        assert!(withdraw(&*engine, &st, &p, &tenant, "lease-1")
            .await
            .unwrap());
        let clock = Arc::new(Clock(std::sync::Mutex::new(Some(chain_base()))));
        let executor = Arc::new(executor_on(&engine, &state).with_chain_clock(clock.clone()));
        assert!(executor
            .sweep_expired_database_volumes()
            .await
            .unwrap()
            .is_empty());
        *clock.0.lock().unwrap() =
            Some(chain_base() + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *engine.wipe_gate.lock().unwrap() = Some((started.clone(), release));

        let sweeping = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.sweep_expired_database_volumes().await })
        };
        started.notified().await;
        sweeping.abort();
        let _ = sweeping.await;
        *engine.wipe_gate.lock().unwrap() = None;

        assert_eq!(
            executor.sweep_expired_database_volumes().await.unwrap(),
            vec![id]
        );
        assert_eq!(
            engine.removed.lock().unwrap().clone(),
            vec![instance.volume_name.clone()]
        );
    }

    /// An epoch reader whose finalized reading the test changes, as a new writer's epoch would.
    struct Switch(std::sync::Mutex<Observation<String>>);

    impl EpochReader for Switch {
        fn finalized(&self) -> Result<Observation<String>, PgError> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    /// DP fence through the real gate: a finalized epoch that names another writer fences a running database,
    /// and its volume is kept when its lease then ends.
    /// DP37: the gate reads the clock after each database's lock, so an observation's age counts the wait for
    /// the lock. One read for each database the gate visits, and each read comes after that database's lock.
    #[tokio::test]
    async fn dp37_the_gate_reads_the_clock_after_each_databases_lock() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp37-clock");
        let a = policy_on();
        let tenant = TenantAccount::from_committed_lease([37u8; 32]);
        let live = Switch(std::sync::Mutex::new(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let p = path_on(&state, &live, &a);
        let _ = placed_and_running(&engine, &st, &p, tenant, "lease-37", 7).await;
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let clock = || {
            reads.fetch_add(1, Ordering::SeqCst);
            10_000
        };
        let mut memory = HashMap::new();
        crate::caller::recheck_write_gate_with_clock(&engine, &st, &p, &clock, &mut memory)
            .await
            .expect("gate pass");
        assert!(
            reads.load(Ordering::SeqCst) >= 1,
            "the gate read no clock after a lock"
        );
    }

    #[tokio::test]
    async fn a_database_the_gate_fences_keeps_its_volume_when_its_lease_ends() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("real-p4");
        let a = policy_on();
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let live = Switch(std::sync::Mutex::new(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let p = path_on(&state, &live, &a);
        let (_instance, id) = placed_and_running(&engine, &st, &p, tenant, "lease-1", 7).await;
        *live.0.lock().unwrap() = Observation {
            epoch: 4,
            writer: "agent-b".into(),
            finalized_height: 11,
        };
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 10_000, &mut memory)
            .await
            .expect("gate pass");
        assert_eq!(
            state.workload(&id).unwrap().phase,
            WorkloadPhase::Fenced,
            "the gate did not fence the database"
        );
        assert!(withdraw(&engine, &st, &p, &tenant, "lease-1")
            .await
            .expect("withdraw"));
        assert!(
            engine.removed.lock().unwrap().is_empty(),
            "a fenced database that ran lost its volume at the lease end"
        );
        assert!(state
            .volume_retentions()
            .unwrap()
            .iter()
            .any(|(key, _)| key == &id));
    }

    #[tokio::test]
    async fn with_the_flag_off_nothing_is_created() {
        let engine = FakeEngine::default();
        let st = store("caller-off");
        let (e, a) = (live_epoch(), policy_on());
        let r = place(
            &engine,
            &st,
            &path(false, &e, &a),
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            TenantAccount::from_committed_lease([7u8; 32]),
            1,
        )
        .await;
        assert!(matches!(r, Err(PgError::Refused(_))));
        assert!(engine.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_spec_without_a_database_places_nothing() {
        let engine = FakeEngine::default();
        let st = store("caller-none");
        let (e, a) = (live_epoch(), policy_on());
        let r = place(
            &engine,
            &st,
            &path(true, &e, &a),
            None,
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            TenantAccount::from_committed_lease([7u8; 32]),
            1,
        )
        .await
        .unwrap();
        assert!(r.is_none());
        assert!(engine.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn with_the_flag_on_the_block_places_on_the_tenant_network() {
        let engine = FakeEngine::default();
        let st = store("caller-on");
        let (e, a) = (live_epoch(), policy_on());
        let (_inst, fence) = place(
            &engine,
            &st,
            &path(true, &e, &a),
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            TenantAccount::from_committed_lease([7u8; 32]),
            1,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(fence.check_write(2).is_ok());
        let created = engine.created.lock().unwrap();
        assert_eq!(
            created
                .last()
                .unwrap()
                .network
                .as_ref()
                .map(|n| n.name().to_string()),
            Some(granted_network().name().to_string())
        );
    }

    #[tokio::test]
    async fn an_unreadable_epoch_creates_nothing() {
        let engine = FakeEngine::default();
        let st = store("caller-epoch");
        let (e, a) = (Epoch(Err(())), policy_on());
        assert!(place(
            &engine,
            &st,
            &path(true, &e, &a),
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            TenantAccount::from_committed_lease([7u8; 32]),
            1,
        )
        .await
        .is_err());
        assert!(engine.calls.lock().unwrap().is_empty());
    }

    /// An order built by the Go client (control-plane/pkg/tenantclient, database-order-v1.json) is accepted, field by
    /// field. The Go test compares its block with the same file, so a drift on either side fails in CI.
    #[test]
    fn an_order_built_by_the_go_client_is_accepted() {
        let raw = include_str!(
            "../../../../control-plane/pkg/tenantclient/testdata/database-order-v1.json"
        );
        let v: serde_json::Value = serde_json::from_str(raw).expect("the shared order file");
        let text = |k: &str| v[k].as_str().expect(k).to_string();
        let bytes = |k: &str| -> Vec<u8> {
            let h = text(k);
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
                .collect()
        };
        let block = DatabaseBlock {
            engine: text("engine"),
            version: v["version"].as_u64().expect("version") as u32,
            image: text("image"),
            members: v["members"].as_u64().expect("members") as u32,
            storage_bytes: v["storage_bytes"].as_u64().expect("storage"),
            memory_bytes: v["memory_bytes"].as_i64().expect("memory"),
            nano_cpus: v["nano_cpus"].as_i64().expect("cpus"),
            pids_limit: v["pids_limit"].as_i64().expect("pids"),
            username: text("username"),
            database: text("database"),
            server_key: bytes("server_key_hex"),
            reuse_lease_id: text("reuse_lease_id"),
            group_id: bytes("group_id_hex"),
        };
        let workload = Uuid::parse_str(&text("workload_id")).expect("workload id");
        assert!(
            spec_from_block(&block, workload, 1 << 30).is_ok(),
            "the Agent refuses an order the Go client builds"
        );
    }

    #[test]
    fn the_block_must_be_stage_one() {
        let w = Uuid::new_v4();
        assert!(spec_from_block(&block(), w, 1 << 30).is_ok());
        for bad in [
            DatabaseBlock {
                version: 16,
                ..block()
            },
            DatabaseBlock {
                members: 2,
                ..block()
            },
            DatabaseBlock {
                engine: "mysql".into(),
                ..block()
            },
            DatabaseBlock {
                image: "postgres:18".into(),
                ..block()
            },
            DatabaseBlock {
                server_key: vec![1u8; 31],
                ..block()
            },
            DatabaseBlock {
                storage_bytes: 0,
                ..block()
            },
        ] {
            assert!(spec_from_block(&bad, w, 1 << 30).is_err());
        }
    }

    #[tokio::test]
    async fn a_record_naming_another_writer_creates_nothing() {
        // this Agent is "agent-a" in the fixture. The record names "agent-b".
        let engine = FakeEngine::default();
        let st = store("caller-dp5");
        let other = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-b".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let r = place(
            &engine,
            &st,
            &path(true, &other, &a),
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            TenantAccount::from_committed_lease([7u8; 32]),
            1,
        )
        .await;
        assert!(r.is_err());
        assert!(engine.calls.lock().unwrap().is_empty());
    }

    /// the record keeps the finalized lease's resource hash as its commitment, so the chain
    /// sweep can compare it with the lease. The block's own figures are rounded up.
    #[tokio::test]
    async fn the_record_keeps_the_finalized_leases_commitment() {
        let engine = FakeEngine::default();
        let st = store("caller-commitment");
        let (e, a) = (live_epoch(), policy_on());
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &e, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let lease_hash = [0x5au8; 32];
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            lease_hash,
            tenant,
            1,
        )
        .await
        .unwrap()
        .unwrap();
        let key = crate::database_secret_key(database_key(&tenant, "lease-1"));
        let record = state.workload(&key).expect("record");
        let deploy = record.verified_deploy.expect("the lease's commitment");
        assert_eq!(deploy.commitment, lease_hash);
        assert_eq!(record.chain, None);
        // The local fingerprint is kept under its own name and is not the commitment.
        assert_ne!(record.spec_hash, lease_hash);
    }

    /// part 2: withdrawing a placement stops it, removes its volume and secrets, and holds no slot.
    #[tokio::test]
    async fn a_withdrawn_placement_is_stopped_wiped_and_holds_nothing() {
        let engine = FakeEngine::default();
        let st = store("caller-withdraw");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let key = crate::database_secret_key(database_key(&tenant, "lease-1"));
        assert!(withdraw(&engine, &st, &p, &tenant, "lease-1")
            .await
            .expect("withdraw"));
        let calls = engine.calls.lock().unwrap().clone();
        assert!(calls.contains(&"stop".to_string()));
        assert!(calls.contains(&"remove_volume".to_string()));
        assert!(state
            .volume_retentions()
            .expect("read")
            .iter()
            .all(|(id, _)| id != &key));
        let record = state.workload(&key).expect("record");
        assert!(!record.phase.consumes_capacity());
        // Withdrawing again finds nothing left to undo once it is done.
        assert!(withdraw(&engine, &st, &p, &tenant, "lease-1").await.is_ok());
    }

    /// the entrypoint's superuser is the Agent's fixed name, never the tenant's role.
    #[test]
    fn the_entrypoint_superuser_is_never_the_tenant_role() {
        let mut s = spec();
        s.username = "tenant_app".into();
        s.database = "tenantdb".into();
        let container = container_spec(&s, std::env::temp_dir(), &granted_network(), "999:999");
        assert!(container
            .env
            .iter()
            .any(|e| e == &format!("POSTGRES_USER={ADMIN_USER}")));
        assert!(!container
            .env
            .iter()
            .any(|e| e == "POSTGRES_USER=tenant_app"));
    }

    /// a live database stops, and keeps its volume, once this Agent is no longer the writer.
    /// reproduction: the record says Fenced while its container runs (the Agent died between
    /// starting the container and writing Running). Another writer is elected. The gate must stop the
    /// container on every pass, not only on the pass that paused it.
    #[tokio::test]
    async fn a_fenced_record_whose_container_runs_is_stopped_while_another_writer_is_elected() {
        let engine = FakeEngine::default();
        let st = store("caller-dp36-fenced-runs");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        assert_eq!(
            recheck_write_gate(&engine, &st, &p, 2, &mut memory)
                .await
                .expect("ok"),
            GatePass::default()
        );
        // The crash state: Fenced in the record, container still running.
        let id = state
            .workloads()
            .unwrap()
            .into_iter()
            .find(|r| agent_core::local_state::is_database_record_id(&r.workload_id))
            .expect("the database record")
            .workload_id;
        let mut record = state.workload(&id).unwrap();
        record.phase = agent_core::local_state::WorkloadPhase::Fenced;
        state.store_workload(&record).unwrap();
        engine.calls.lock().unwrap().clear();
        // Another writer is elected; the gate runs twice.
        let other = Epoch(Ok(Observation {
            epoch: 4,
            writer: "agent-b".into(),
            finalized_height: 11,
        }));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &other,
            state,
            ..path(true, &other, &a)
        };
        for now in [3, 4] {
            recheck_write_gate(&engine, &st, &q, now, &mut memory)
                .await
                .expect("the gate acts");
        }
        assert!(
            engine.calls.lock().unwrap().iter().any(|c| c == "stop"),
            "a Fenced container that runs must be stopped by the gate"
        );
    }

    #[tokio::test]
    async fn a_database_stops_when_this_agent_is_no_longer_the_writer() {
        let engine = FakeEngine::default();
        let st = store("caller-dp15-stop");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let mut memory = HashMap::new();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed while this Agent is the writer");
        assert_eq!(
            recheck_write_gate(&engine, &st, &p, 2, &mut memory)
                .await
                .expect("recheck"),
            GatePass::default()
        );
        assert!(!engine.calls.lock().unwrap().contains(&"stop".to_string()));

        let theirs = Epoch(Ok(Observation {
            epoch: 4,
            writer: "agent-b".into(),
            finalized_height: 11,
        }));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &theirs,
            state,
            ..path(true, &theirs, &a)
        };
        let stopped = recheck_write_gate(&engine, &st, &q, 3, &mut memory)
            .await
            .expect("recheck");
        assert_eq!(stopped.stopped.len(), 1);
        assert!(engine.calls.lock().unwrap().contains(&"stop".to_string()));
        // a gate stop is reversible; no retention clock starts before the lease ends.
        let held = state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(id, _)| id == &stopped.stopped[0]);
        assert!(held.is_none_or(|(_, r)| r.retained_until.is_none()));
    }

    /// one failed read does not stop a database whose last finalized observation is still fresh.
    #[tokio::test]
    async fn a_failed_read_within_the_staleness_bound_keeps_the_database() {
        let engine = FakeEngine::default();
        let st = store("caller-dp15-retry");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        let ok = recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("recheck");
        assert_eq!(ok, GatePass::default());
        let none = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &none,
            state,
            ..path(true, &none, &a)
        };
        let stopped = recheck_write_gate(&engine, &st, &q, 3, &mut memory)
            .await
            .expect("recheck after one failed read");
        assert!(
            stopped.stopped.is_empty(),
            "one failed read must not stop it: {stopped:?}"
        );
        assert!(!engine.calls.lock().unwrap().contains(&"stop".to_string()));
    }

    /// (outage): reads that fail longer than the staleness bound stop the database; when the
    /// finalized reads come back, the same database is started again by the gate, by itself.
    #[tokio::test]
    async fn a_database_stops_after_an_outage_longer_than_the_bound_and_starts_when_reads_return() {
        let engine = FakeEngine::default();
        let st = store("caller-dp15-outage");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        // The fence verifies the last finalized read at t = 2.
        assert_eq!(
            recheck_write_gate(&engine, &st, &p, 2, &mut memory)
                .await
                .expect("ok"),
            GatePass::default()
        );
        // Reads fail; still inside the bound, nothing stops.
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        assert_eq!(
            recheck_write_gate(&engine, &st, &q, 5_000, &mut memory)
                .await
                .expect("inside the bound"),
            GatePass::default()
        );
        // Past the bound (2 + 10_000 ms): the database stops.
        let stopped = recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("stop");
        assert_eq!(
            stopped.stopped.len(),
            1,
            "the database must stop after the outage"
        );
        let id = stopped.stopped[0].clone();
        assert_eq!(
            state
                .workloads()
                .unwrap()
                .into_iter()
                .find(|r| r.workload_id == id)
                .unwrap()
                .phase,
            agent_core::local_state::WorkloadPhase::Fenced
        );
        // Reads still failing: it stays stopped and nothing starts.
        assert_eq!(
            recheck_write_gate(&engine, &st, &q, 10_500, &mut memory)
                .await
                .expect("still down"),
            GatePass::default()
        );
        // Reads come back with a newer finalized height: the gate starts it again by itself.
        let back = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 11,
        }));
        let r = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &back,
            state,
            ..path(true, &back, &a)
        };
        let restarted = recheck_write_gate(&engine, &st, &r, 10_600, &mut memory)
            .await
            .expect("restart");
        assert_eq!(restarted.restarted, vec![id.clone()]);
        assert_eq!(
            state
                .workloads()
                .unwrap()
                .into_iter()
                .find(|r| r.workload_id == id)
                .unwrap()
                .phase,
            agent_core::local_state::WorkloadPhase::Running
        );
        assert!(engine.calls.lock().unwrap().contains(&"start".to_string()));
    }

    /// (restart): the gate's stop is on disk, so a fresh pass after an Agent restart (new
    /// memory) starts the database again once the finalized reads allow it.
    #[tokio::test]
    async fn a_gate_stop_survives_a_restart_and_is_undone_by_a_fresh_read() {
        let engine = FakeEngine::default();
        let st = store("caller-dp15-restart");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        let stopped = recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("stop");
        assert_eq!(stopped.stopped.len(), 1);
        assert_eq!(state.gate_stopped_ids().expect("read"), stopped.stopped);
        // A restart: the memory is gone. Reads are back at a newer height.
        let mut fresh = HashMap::new();
        let back = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 11,
        }));
        let r = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &back,
            state,
            ..path(true, &back, &a)
        };
        let restarted = recheck_write_gate(&engine, &st, &r, 20_000, &mut fresh)
            .await
            .expect("restart");
        assert_eq!(restarted.restarted, stopped.stopped);
        assert!(state.gate_stopped_ids().expect("read").is_empty());
    }

    /// The gate's restart of a database it stopped goes through the group step before it returns.
    /// a paused database whose Docker does not answer is not restarted, and no attempt is counted.
    #[tokio::test]
    async fn dp74_a_silent_docker_during_a_pause_is_no_restart_attempt() {
        let engine = FakeEngine::default();
        let st = store("caller-dp74-silent");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let db_id = state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| agent_core::local_state::is_database_record_id(&r.workload_id))
            .expect("database")
            .workload_id;
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("stop");
        engine
            .start_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
        engine
            .inspect_silent
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for step in 0..12u64 {
            let next = Epoch(Ok(Observation {
                epoch: 3,
                writer: "agent-a".into(),
                finalized_height: 11 + step,
            }));
            let rn = DatabasePath {
                genesis: TEST_GENESIS,
                epochs: &next,
                state,
                ..path(true, &next, &a)
            };
            let _ =
                recheck_write_gate(&engine, &st, &rn, 20_000 + step * 100_000, &mut memory).await;
        }
        let starts = engine
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.as_str() == "start")
            .count();
        assert_eq!(starts, 0, "a silent Docker is not an attempt to start");
        assert_eq!(memory[db_id.as_str()].restart_attempts, 0);
        assert_eq!(
            state.workload(db_id.as_str()).expect("record").phase,
            WorkloadPhase::Fenced,
            "the paused database is still paused while Docker is silent"
        );
    }

    /// The gone rule ('s rest): a paused database whose container was removed is Failed at its next pass.
    #[tokio::test]
    async fn a_paused_database_whose_container_is_gone_is_failed_at_once() {
        let engine = FakeEngine::default();
        let st = store("caller-gone");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let (instance, _) = place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        // The database runs before its container goes: a start that succeeds is a run.
        engine
            .start(
                &instance.container_id,
                agent_core::gate::StartMounts::Volumes(&[instance.volume_name.as_str()]),
            )
            .await
            .expect("started");
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("stop");
        engine
            .inspect_missing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let next = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 11,
        }));
        let rn = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &next,
            state,
            ..path(true, &next, &a)
        };
        let _ = recheck_write_gate(&engine, &st, &rn, 20_000, &mut memory).await;
        let db_id = state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| agent_core::local_state::is_database_record_id(&r.workload_id))
            .expect("database")
            .workload_id;
        assert_eq!(
            state.workload(db_id.as_str()).expect("record").phase,
            WorkloadPhase::Failed,
            "a container that is gone is Failed at once, not left Starting"
        );
        // Item 6: the database's end writes its retention, and its volume is kept, not removed.
        let retention = state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(id, _)| id == &db_id)
            .map(|(_, entry)| entry);
        let entry = retention.expect("a database that gets Failed has a retention");
        assert_eq!(
            entry.chain_period_secs,
            agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS,
            "a database that may have run gets the full retention period"
        );
        assert!(
            entry.retained_until.is_some(),
            "the host deadline is written at the end"
        );
        assert!(
            engine.removed.lock().unwrap().is_empty(),
            "a gone container's volume was removed at once"
        );
    }

    /// a paused database whose restart keeps failing is restarted only as often as the start loop
    /// allows: START_ATTEMPTS tries, then the gate leaves it.
    #[tokio::test]
    async fn dp66_the_gates_restarts_stop_after_the_start_loops_limit() {
        let engine = FakeEngine::default();
        let st = store("caller-dp66-restart-limit");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("stop");
        // The writer is back, and every restart is refused.
        engine
            .start_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let starts = |engine: &FakeEngine| {
            engine
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.as_str() == "start")
                .count()
        };
        for step in 0..40u64 {
            // A newer finalized height each pass, as a live chain gives; every pass is due, so the delays
            // do not hold a try back here. A failed restart is reported as an error of the pass.
            let next = Epoch(Ok(Observation {
                epoch: 3,
                writer: "agent-a".into(),
                finalized_height: 11 + step,
            }));
            let rn = DatabasePath {
                genesis: TEST_GENESIS,
                epochs: &next,
                state,
                ..path(true, &next, &a)
            };
            let _ =
                recheck_write_gate(&engine, &st, &rn, 20_000 + step * 100_000, &mut memory).await;
        }

        assert_eq!(
            starts(&engine),
            crate::epoch_source::START_ATTEMPTS as usize,
            "the gate restarts a paused database no more often than the start loop"
        );
    }

    #[tokio::test]
    async fn the_gates_restart_goes_through_the_group_step() {
        let engine = FakeEngine::default();
        let st = store("caller-dp54-restart-step");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        let stopped = recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("stop");
        assert_eq!(stopped.stopped.len(), 1);
        // A restart: the memory is gone, and the reads are back at a newer height.
        let mut fresh = HashMap::new();
        let back = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 11,
        }));
        let r = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &back,
            state,
            ..path(true, &back, &a)
        };
        let hook = std::sync::Arc::new(CountingHook::default());
        let restart_engine = crate::started::GuardedEngine::new(
            std::sync::Arc::new(FakeEngine {
                report_running: std::sync::atomic::AtomicBool::new(true),
                ..Default::default()
            }),
            Some(hook.clone()),
        );
        let restarted = recheck_write_gate(&restart_engine, &st, &r, 20_000, &mut fresh)
            .await
            .expect("restart");
        assert_eq!(restarted.restarted, stopped.stopped);
        assert_eq!(
            hook.starts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the gate's restart goes through the group step"
        );
    }

    /// ADR-075 Amendment 2: a block without a valid group id is refused before anything is created.
    #[test]
    fn a_block_without_a_valid_group_id_is_refused() {
        let mut b = block();
        b.group_id = vec![];
        assert!(spec_from_block(&b, Uuid::new_v4(), 1 << 30).is_err());
        b.group_id = vec![0u8; 32];
        assert!(spec_from_block(&b, Uuid::new_v4(), 1 << 30).is_err());
        b.group_id = vec![3u8; 32];
        assert!(spec_from_block(&b, Uuid::new_v4(), 1 << 30).is_ok());
    }

    /// A database takes the same smallest CPU order as any container.
    #[test]
    fn a_block_below_the_smallest_cpu_order_is_refused() {
        let mut b = block();
        for (nano_cpus, accepted) in [(1, false), (9_999_999, false), (10_000_000, true)] {
            b.nano_cpus = nano_cpus;
            assert_eq!(
                spec_from_block(&b, Uuid::new_v4(), 1 << 30).is_ok(),
                accepted,
                "{nano_cpus}"
            );
        }
    }

    #[test]
    fn a_block_outside_the_storage_and_process_bounds_is_refused() {
        for (storage_bytes, pids_limit, accepted) in [
            (1, 256, false),
            ((1 << 30) - 1, 256, false),
            (1 << 30, 256, true),
            (1 << 30, 512, true),
            (1 << 30, 513, false),
            (1 << 30, i64::MAX, false),
        ] {
            let mut b = block();
            (b.storage_bytes, b.pids_limit) = (storage_bytes, pids_limit);
            assert_eq!(
                spec_from_block(&b, Uuid::new_v4(), 1 << 30).is_ok(),
                accepted,
                "{storage_bytes} bytes, {pids_limit} processes"
            );
        }
    }

    /// ADR-075 Amendment 2: a second database with the same tenant and group id is refused, and a
    /// withdrawn database frees its group id.
    #[tokio::test]
    async fn a_second_database_for_the_same_tenant_and_group_is_refused_until_the_first_is_withdrawn(
    ) {
        let engine = FakeEngine::default();
        let st = store("caller-group-claim");
        let mine = live_epoch();
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("first placed");
        let second = place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(
            second.is_err(),
            "a second database with the same group must be refused"
        );
        withdraw(&engine, &st, &p, &tenant, "lease-1")
            .await
            .expect("withdrawn");
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-3",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("the group id is free after withdraw");
    }

    /// a gate pause does not restart a database whose lease has ended, even when the reads allow it.
    #[tokio::test]
    async fn a_paused_database_is_not_restarted_after_its_lease_ended() {
        let engine = FakeEngine::default();
        let st = store("caller-dp26-lease-end");
        let mine = live_epoch();
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        let stopped = recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("pause");
        assert_eq!(stopped.stopped.len(), 1);
        let back = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 11,
        }));
        let r = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &back,
            state,
            wall_unix: LEASE_END + 1,
            ..path(true, &back, &a)
        };
        let pass = recheck_write_gate(&engine, &st, &r, 20_000, &mut memory)
            .await
            .expect("pass after the lease end");
        assert!(
            pass.restarted.is_empty(),
            "a lease that ended must not restart the database"
        );
        assert!(!engine.calls.lock().unwrap().contains(&"start".to_string()));
    }

    /// a read from a node one block behind is not another writer and does not pause a database.
    #[tokio::test]
    async fn a_read_one_block_behind_does_not_pause_the_database() {
        let engine = FakeEngine::default();
        let st = store("caller-dp30-behind");
        let mine = live_epoch();
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let behind = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 9,
        }));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &behind,
            state,
            ..path(true, &behind, &a)
        };
        let pass = recheck_write_gate(&engine, &st, &q, 3, &mut memory)
            .await
            .expect("pass");
        assert!(pass.stopped.is_empty());
        assert!(!engine.calls.lock().unwrap().contains(&"stop".to_string()));
    }

    /// a tenant's stop that holds the operation lock first is final: the gate waits for it, reads
    /// the record again, and does not start the database.
    #[tokio::test]
    async fn a_tenant_stop_that_wins_the_lock_is_not_undone_by_the_gate() {
        let engine = FakeEngine::default();
        let st = store("caller-dp27-race");
        let mine = live_epoch();
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let mut memory = HashMap::new();
        recheck_write_gate(&engine, &st, &p, 2, &mut memory)
            .await
            .expect("ok");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        let paused = recheck_write_gate(&engine, &st, &q, 10_003, &mut memory)
            .await
            .expect("pause");
        let id = paused.stopped[0].clone();
        let lock = tokio::sync::Mutex::new(());
        let back = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 11,
        }));
        let r = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &back,
            state,
            operations: Some(&lock),
            ..path(true, &back, &a)
        };
        // The tenant's stop takes the lock first and makes the stop final; the gate then runs.
        let tenant_stop = async {
            let _guard = lock.lock().await;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let mut record = state.workload(&id).expect("record");
            record.phase = agent_core::local_state::WorkloadPhase::Retained;
            state.store_workload(&record).expect("stored");
        };
        let gate = async {
            recheck_write_gate(&engine, &st, &r, 10_600, &mut memory)
                .await
                .expect("gate pass")
        };
        let ((), pass) = tokio::join!(tenant_stop, gate);
        assert!(
            pass.restarted.is_empty(),
            "the gate must not start a database the tenant ended"
        );
        assert!(!engine.calls.lock().unwrap().contains(&"start".to_string()));
        assert_eq!(
            state.workload(&id).expect("record").phase,
            agent_core::local_state::WorkloadPhase::Retained
        );
    }

    /// (reproduction): a placement that finishes while the gate waits for the lock adds its container.
    /// The gate reads the record again under the lock and stops that container, not the stale view.
    #[tokio::test]
    async fn the_gate_stops_the_container_a_placement_added_while_it_waited() {
        let engine = FakeEngine::default();
        let st = store("caller-dp27-late");
        let mine = live_epoch();
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let id = state
            .workloads()
            .unwrap()
            .into_iter()
            .find(|r| agent_core::local_state::is_database_record_id(&r.workload_id))
            .expect("record")
            .workload_id;
        // The gate lists the record while it has no container yet (the placement is still running).
        let mut before = state.workload(&id).expect("record");
        before.container_id = None;
        before.phase = agent_core::local_state::WorkloadPhase::Starting;
        state.store_workload(&before).expect("stored");
        let mut memory = HashMap::new();
        let mine_ok = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &mine,
            ..path(true, &mine, &a)
        };
        let good = DatabasePath { state, ..mine_ok };
        recheck_write_gate(&engine, &st, &good, 2, &mut memory)
            .await
            .expect("verified");
        let down = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &down,
            state,
            ..path(true, &down, &a)
        };
        let lock = tokio::sync::Mutex::new(());
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            operations: Some(&lock),
            ..q
        };
        let placement_finishes = async {
            let _guard = lock.lock().await;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let mut record = state.workload(&id).expect("record");
            record.container_id = Some("late-container".into());
            record.phase = agent_core::local_state::WorkloadPhase::Running;
            state.store_workload(&record).expect("stored");
        };
        let gate = async { recheck_write_gate(&engine, &st, &q, 10_003, &mut memory).await };
        let ((), pass) = tokio::join!(placement_finishes, gate);
        let pass = pass.expect("gate pass");
        assert_eq!(pass.stopped, vec![id.clone()]);
        assert!(
            engine.calls.lock().unwrap().contains(&"stop".to_string()),
            "the container the placement added must be stopped"
        );
        let after = state.workload(&id).expect("record");
        assert_eq!(after.container_id.as_deref(), Some("late-container"));
    }

    /// a placement waits while the operation lock is held elsewhere (a gate pass or a stop).
    #[tokio::test]
    async fn a_placement_waits_for_the_operation_lock() {
        let engine = FakeEngine::default();
        let st = store("caller-dp33-lock");
        let mine = live_epoch();
        let a = policy_on();
        let state = fresh_state();
        let lock = tokio::sync::Mutex::new(());
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            operations: Some(&lock),
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let _held = lock.lock().await;
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(30),
            place(
                &engine,
                &st,
                &p,
                Some(&block()),
                "lease-1",
                LEASE_END,
                [0x33u8; 32],
                tenant,
                1,
            ),
        )
        .await;
        assert!(waited.is_err(), "the placement must wait for the lock");
        assert!(
            engine.calls.lock().unwrap().is_empty(),
            "nothing is created while it waits"
        );
    }

    /// a database whose epoch cannot be read is stopped too; no reader means refused.
    #[tokio::test]
    async fn a_database_stops_when_the_epoch_cannot_be_read() {
        let engine = FakeEngine::default();
        let st = store("caller-dp15-noreader");
        let mine = Epoch(Ok(Observation {
            epoch: 3,
            writer: "agent-a".into(),
            finalized_height: 10,
        }));
        let a = policy_on();
        let state = fresh_state();
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state,
            ..path(true, &mine, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed");
        let none = Epoch(Err(()));
        let q = DatabasePath {
            genesis: TEST_GENESIS,
            epochs: &none,
            state,
            ..path(true, &none, &a)
        };
        assert_eq!(
            recheck_write_gate(&engine, &st, &q, 2, &mut HashMap::new())
                .await
                .expect("recheck")
                .stopped
                .len(),
            1
        );
    }

    #[test]
    fn the_database_key_comes_from_the_tenant_and_the_lease_only() {
        let t7 = TenantAccount::from_committed_lease([7u8; 32]);
        let t8 = TenantAccount::from_committed_lease([8u8; 32]);
        // Same tenant and lease: the same key. Another tenant or another lease: another key.
        assert_eq!(database_key(&t7, "lease-1"), database_key(&t7, "lease-1"));
        assert_ne!(database_key(&t7, "lease-1"), database_key(&t8, "lease-1"));
        assert_ne!(database_key(&t7, "lease-1"), database_key(&t7, "lease-2"));
    }

    #[tokio::test]
    async fn a_placement_is_recorded_under_its_lease_with_its_capacity_slot() {
        let engine = FakeEngine::default();
        let st = store("caller-record");
        let (e, a) = (live_epoch(), policy_on());
        let p = path(true, &e, &a);
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let key = crate::database_secret_key(database_key(&tenant, "lease-1"));
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .unwrap();
        let record = p.state.workload(&key).expect("recorded");
        assert_eq!(record.lease_id, "lease-1");
        assert_eq!(record.lease_end, Some(LEASE_END));
        assert_eq!(record.tenant, Some(tenant.account()));
        assert!(record.container_id.is_some());
        assert_eq!(record.phase, WorkloadPhase::Starting);
        assert!(record.phase.consumes_capacity());
    }

    #[tokio::test]
    async fn a_database_takes_no_slot_beyond_max_workloads_and_creates_nothing() {
        let engine = FakeEngine::default();
        let st = store("caller-slot");
        let (e, a) = (live_epoch(), policy_on());
        let mut p = path(true, &e, &a);
        p.max_workloads = 1;
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .unwrap();
        let before = engine.calls.lock().unwrap().len();
        let refused = place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(engine.calls.lock().unwrap().len(), before);
    }

    #[tokio::test]
    async fn a_recorded_database_survives_a_restart_with_its_lease_end() {
        let engine = FakeEngine::default();
        let st = store("caller-restart");
        let (e, a) = (live_epoch(), policy_on());
        let dir = std::env::temp_dir().join(format!("pgdb-restart-{}", Uuid::new_v4()));
        let state = LocalState::open(&dir).expect("state");
        let p = DatabasePath {
            genesis: TEST_GENESIS,
            state: &state,
            ..path(true, &e, &a)
        };
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let key = crate::database_secret_key(database_key(&tenant, "lease-1"));
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .unwrap();
        drop(p);
        drop(state);
        let reopened = LocalState::open(&dir).expect("reopen");
        let record = reopened.workload(&key).expect("still recorded");
        assert_eq!(record.lease_end, Some(LEASE_END));
        assert!(record.container_id.is_some());
    }

    #[tokio::test]
    async fn a_tenant_at_the_cap_of_four_database_volumes_gets_no_fifth_and_nothing_is_created() {
        use agent_core::local_state::VolumeRetention;
        let engine = FakeEngine::default();
        let st = store("caller-cap");
        let (e, a) = (live_epoch(), policy_on());
        let p = path(true, &e, &a);
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        for n in 0..4 {
            let id = format!("retained-{n}");
            p.state
                .begin_volume_retention(
                    &id,
                    &VolumeRetention {
                        tenant: tenant.account(),
                        volume_name: format!("v-{n}"),
                        retained_until: None,
                        volume_bytes: 1 << 30,
                        chain_period_secs: 0,
                        chain_until: None,
                    },
                )
                .unwrap();
            p.state
                .end_database_retention(&id, None, true, LEASE_END)
                .unwrap();
        }
        let r = place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-3",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(r.is_err());
        assert!(engine.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_volume_that_does_not_fit_beside_the_held_ones_creates_nothing() {
        let engine = FakeEngine::default();
        let st = store("caller-disk");
        let (e, a) = (live_epoch(), policy_on());
        let mut p = path(true, &e, &a);
        // The disk holds exactly one of the fixture's 1 GiB volumes.
        p.disk_capacity_bytes = 1 << 30;
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .unwrap();
        let before = engine.calls.lock().unwrap().len();
        let refused = place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(engine.calls.lock().unwrap().len(), before);
        assert!(p
            .state
            .workload(&crate::database_secret_key(database_key(
                &tenant, "lease-2"
            )))
            .is_err());
    }

    #[test]
    fn a_reuse_request_is_refused_until_the_reuse_path_is_accepted() {
        let reuse = DatabaseBlock {
            reuse_lease_id: "lease-0".into(),
            ..block()
        };
        assert!(spec_from_block(&reuse, Uuid::new_v4(), 1 << 30).is_err());
        assert!(spec_from_block(&block(), Uuid::new_v4(), 1 << 30).is_ok());
    }

    #[test]
    fn a_database_record_is_in_a_key_space_no_workload_id_can_reach() {
        let t = TenantAccount::from_committed_lease([7u8; 32]);
        let key = crate::database_secret_key(database_key(&t, "lease-1"));
        assert!(key.starts_with("pgdb-"));
        // A tenant's workload id must be a plain UUID, so it can never equal a database key.
        assert!(uuid::Uuid::parse_str(&key).is_err());
    }

    // Crash points through the real placement, with a real local state.
    /// Crash points through the real placement, with a real local state. A failed step leaves the state as a
    /// crash at that step would; the second placement is the Agent's restart.
    use std::sync::atomic::Ordering;

    fn creates(engine: &FakeEngine) -> Vec<String> {
        engine
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.starts_with("create"))
            .cloned()
            .collect()
    }

    /// Crash after the setup began and before the setup exited 0: no marker, no serving container. On
    /// restart nothing is set up again and nothing is served.
    #[tokio::test]
    async fn a_crash_during_the_setup_is_set_up_again_on_restart() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_exit.store(1, Ordering::SeqCst);
        // A setup that did not exit 0 leaves no marker: the marker helper reports it absent.
        engine.marker_exit.store(3, Ordering::SeqCst);
        let st = store("crash-setup");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_err(), "a setup that did not exit 0 serves nothing");
        // The restart: the marker is confirmed absent, the setup now exits 0 and its marker is written.
        engine.setup_exit.store(0, Ordering::SeqCst);
        *engine.check_exit.lock().unwrap() = Some(3);
        engine.marker_exit.store(0, Ordering::SeqCst);
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(second.is_ok(), "the setup is run again: {:?}", second.err());
        let made = creates(&engine);
        assert!(made.contains(&"create_setup".to_string()), "{made:?}");
        assert_eq!(
            made.last().map(String::as_str),
            Some("create"),
            "served last: {made:?}"
        );
        let id = crate::database_secret_key(database_key(&tenant, "lease-c1"));
        let setup = state.setup_record(&id).unwrap().expect("a record");
        assert!(setup.complete, "the record completes after the marker");
    }

    /// FS15 (a): the Agent stopped after the placement's record was reserved and before its setup record
    /// was written. The record holds no container and there is no volume: the placement goes on as a new one.
    #[tokio::test]
    async fn fs15_a_a_placement_with_no_setup_record_and_no_volume_is_placed_as_new() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("fs15-a");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([22u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs15a",
            LEASE_END,
            [0x22u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_ok(), "{:?}", first.err());
        // The crash state: the record is reserved with no container id, and no setup record is written.
        let id = crate::database_secret_key(database_key(&tenant, "lease-fs15a"));
        let mut rec = state.workload(&id).unwrap();
        rec.container_id = None;
        state.store_workload(&rec).unwrap();
        state.forget_setup_record(&id).unwrap();
        // ... and the crash came before the volume was created, so there is none.
        let volume = super::super::caller::database_volume_name(&id);
        engine.volumes.lock().unwrap().retain(|v| v != &volume);
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs15a",
            LEASE_END,
            [0x22u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(
            second.is_ok(),
            "a reserved placement with nothing created is placed again: {:?}",
            second.err()
        );
        assert!(state.workload(&id).unwrap().container_id.is_some());
    }

    /// FS15 (b): the Agent stopped after the setup completed and before the serving container's id was
    /// stored. The database is served on the next start, and nothing is refused for ever.
    #[tokio::test]
    async fn fs15_b_a_completed_setup_without_a_stored_serving_id_is_served_again() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("fs15-b");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([23u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs15b",
            LEASE_END,
            [0x23u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_ok(), "{:?}", first.err());
        let id = crate::database_secret_key(database_key(&tenant, "lease-fs15b"));
        let mut rec = state.workload(&id).unwrap();
        rec.container_id = None;
        state.store_workload(&rec).unwrap();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs15b",
            LEASE_END,
            [0x23u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(
            second.is_ok(),
            "a completed setup with no stored serving id is served: {:?}",
            second.err()
        );
        assert!(state.workload(&id).unwrap().container_id.is_some());
    }

    /// FS16: a retry does not count its own volume against the tenant's cap of four. The tenant holds
    /// three other volumes and this database's own: the retry is answered as already placed, not refused.
    #[tokio::test]
    async fn fs16_a_retry_does_not_count_its_own_volume_against_the_cap() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("fs16-cap");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([24u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs16a",
            LEASE_END,
            [0x24u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_ok(), "{:?}", first.err());
        for i in 0..3u8 {
            state
                .begin_volume_retention(
                    &format!("pgdb-other-{i}"),
                    &agent_core::local_state::VolumeRetention {
                        tenant: tenant.account(),
                        volume_name: format!("other-{i}"),
                        retained_until: None,
                        volume_bytes: 1 << 20,
                        chain_period_secs: 0,
                        chain_until: None,
                    },
                )
                .unwrap();
        }
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs16a",
            LEASE_END,
            [0x24u8; 32],
            tenant,
            2,
        )
        .await;
        if let Err(PgError::Refused(text)) = &second {
            panic!("a retry counted its own volume against the cap: {text}");
        }
    }

    /// FS16: a retry does not need room for a second copy of its own volume. The disk holds exactly the
    /// one volume the database uses, and the retry is answered as already placed.
    #[tokio::test]
    async fn fs16_b_retry_does_not_count_its_own_bytes_against_the_disk() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("fs16-disk");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([25u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs16b",
            LEASE_END,
            [0x25u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_ok(), "{:?}", first.err());
        let id = crate::database_secret_key(database_key(&tenant, "lease-fs16b"));
        let own = state
            .volume_retentions()
            .unwrap()
            .into_iter()
            .find(|(k, _)| *k == id)
            .expect("the first placement keeps its volume entry")
            .1;
        let mut p = path_on(&state, &e, &a);
        p.disk_capacity_bytes = own.volume_bytes;
        let second = place(
            &engine,
            &st,
            &p,
            Some(&block()),
            "lease-fs16b",
            LEASE_END,
            [0x25u8; 32],
            tenant,
            2,
        )
        .await;
        if let Err(PgError::Refused(text)) = &second {
            panic!("a retry counted its own bytes against the disk: {text}");
        }
    }

    /// The Agent stopped before each engine step in turn, as a crash would, then started again on what
    /// was left on disk. The steps are counted by the runs themselves: the loop goes on until a run is not
    /// stopped. A step added later is covered without a change here. Each restart must end in one working
    /// database or a clean refusal: never two serving containers, never a record stuck for good, and never a
    /// volume lost after its data was written.
    #[test]
    fn a_stop_before_each_engine_step_then_a_fresh_start_ends_in_one_database_or_a_clean_refusal() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tenant = TenantAccount::from_committed_lease([31u8; 32]);
        let id = crate::database_secret_key(database_key(&tenant, "lease-stop"));
        let volume = super::super::caller::database_volume_name(&id);
        let serving_live = |engine: &FakeEngine| -> usize {
            let made = engine
                .created
                .lock()
                .unwrap()
                .iter()
                .filter(|s| s.name.starts_with("openinfra-pg-"))
                .count();
            let gone = engine
                .removed_ids
                .lock()
                .unwrap()
                .iter()
                .filter(|i| i.as_str() == "c-1")
                .count();
            made.saturating_sub(gone)
        };
        let mut crashed_runs = 0usize;
        let mut n = 1usize;
        loop {
            let dir = std::env::temp_dir().join(format!("pgdb-stop-{}", Uuid::new_v4()));
            let engine = FakeEngine::default();
            let st = store(&format!("stop-{n}"));
            let (e, a) = (live_epoch(), policy_on());
            engine
                .crash_at
                .store(n, std::sync::atomic::Ordering::SeqCst);
            let state = Arc::new(LocalState::open(&dir).expect("state"));
            let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                rt.block_on(place(
                    &engine,
                    &st,
                    &path_on(&state, &e, &a),
                    Some(&block()),
                    "lease-stop",
                    LEASE_END,
                    [0x31u8; 32],
                    tenant,
                    1,
                ))
            }));
            drop(state);
            if first.is_ok() {
                // The run was not stopped: every step has run, so the count is complete.
                let steps = engine.steps.load(std::sync::atomic::Ordering::SeqCst);
                assert!(
                    steps >= n - 1,
                    "a run that is not stopped takes all its steps"
                );
                assert!(
                    serving_live(&engine) <= 1,
                    "a clean run serves one database"
                );
                assert!(steps > 0, "the clean run takes steps");
                let _ = std::fs::remove_dir_all(&dir);
                println!(
                    "the placement takes {} engine steps; stopped before each: {crashed_runs} runs",
                    n - 1
                );
                break;
            }
            crashed_runs += 1;
            // The setup began before the stop: its data may be on the volume now.
            let setup_began = engine
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "create_setup");
            // The restart: the Agent reads its disk again, clears what an unfinished setup left, and
            // places the database again.
            engine
                .crash_at
                .store(0, std::sync::atomic::Ordering::SeqCst);
            let state = Arc::new(LocalState::open(&dir).expect("the state is read again"));
            rt.block_on(crate::setup_cleanup::clear_unfinished_setups(
                &engine, &state,
            ))
            .expect("the leftovers of a stop are cleared");
            let second = rt.block_on(place(
                &engine,
                &st,
                &path_on(&state, &e, &a),
                Some(&block()),
                "lease-stop",
                LEASE_END,
                [0x31u8; 32],
                tenant,
                2,
            ));
            let live = serving_live(&engine);
            assert!(live <= 1, "stop before step {n}: two serving containers");
            match second {
                Ok(Some(_)) => {
                    assert_eq!(live, 1, "stop before step {n}: served without a container");
                    assert!(
                        engine.volumes.lock().unwrap().contains(&volume),
                        "stop before step {n}: served without its volume"
                    );
                }
                Ok(None) => panic!("stop before step {n}: a block was placed and nothing served"),
                Err(PgError::Refused(text)) => {
                    assert!(!text.is_empty(), "stop before step {n}: a refusal says why");
                    assert_eq!(
                        live, 0,
                        "stop before step {n}: refused with a container served"
                    );
                    if setup_began {
                        assert!(
                            engine.volumes.lock().unwrap().contains(&volume),
                            "stop before step {n}: the data was written and the volume is gone"
                        );
                    }
                }
                Err(error) => panic!(
                    "stop before step {n}: neither a database nor a clean refusal: {error:?}"
                ),
            }
            let _ = std::fs::remove_dir_all(&dir);
            n += 1;
        }
        assert!(crashed_runs > 0, "the loop stopped at least one run");
    }

    /// DP20: a database withdrawn before it ran had its volume removed, so a redelivery of the same spec
    /// places it again. Nothing is answered as placed when nothing exists.
    #[tokio::test]
    async fn dp20_a_withdrawn_database_that_never_ran_is_placed_again() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp20-a");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([38u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-dp20a",
            LEASE_END,
            [0x38u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_ok(), "{:?}", first.err());
        withdraw(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            &tenant,
            "lease-dp20a",
        )
        .await
        .expect("the withdraw");
        let again = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-dp20a",
            LEASE_END,
            [0x38u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(
            again.is_ok(),
            "a withdrawn database with nothing behind it is placed again: {:?}",
            again.err()
        );
    }

    /// DP20: a database withdrawn after it ran keeps its volume, so a redelivery is refused, not served again.
    #[tokio::test]
    async fn dp20_a_withdrawn_database_that_ran_is_not_served_again() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp20-b");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([39u8; 32]);
        let _ = placed_and_running(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            tenant,
            "lease-dp20b",
            7,
        )
        .await;
        withdraw(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            &tenant,
            "lease-dp20b",
        )
        .await
        .expect("the withdraw");
        let again = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-dp20b",
            LEASE_END,
            [0x39u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(
            again.is_err(),
            "a database that ran and was withdrawn is not served again: {:?}",
            again.ok().map(|o| o.is_some())
        );
    }

    fn wipes(engine: &FakeEngine) -> usize {
        engine
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.as_str() == "remove_volume")
            .count()
    }

    /// The Agent's start after a crash in the middle of a setup: the setup container is still there, its
    /// record says the setup is unfinished, and its volume holds the data. The leftover is stopped, confirmed,
    /// and removed. The volume and the record are left as they were.
    #[tokio::test]
    async fn a_crash_mid_setup_leaves_a_container_the_start_removes_and_nothing_else() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_outlives.store(true, Ordering::SeqCst);
        engine.inspect_silent.store(true, Ordering::SeqCst);
        let st = store("fs11-crash");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let _ = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-k1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        let volumes = engine.volumes.lock().unwrap().clone();
        let id = crate::database_secret_key(database_key(&tenant, "lease-k1"));
        // The restart: the Agent can read its containers again and the setup is no longer running.
        engine.inspect_silent.store(false, Ordering::SeqCst);
        let removed = crate::setup_cleanup::clear_unfinished_setups(&engine, &state)
            .await
            .expect("cleared");
        assert_eq!(removed, vec!["setup-1".to_string()]);
        assert_eq!(
            *engine.volumes.lock().unwrap(),
            volumes,
            "the volume is untouched"
        );
        assert!(
            state
                .setup_record(&id)
                .unwrap()
                .is_some_and(|r| !r.complete),
            "the record is untouched"
        );
    }

    /// FS18/FS23: the marker helpers and the diagnostic listing a stopped Agent left are cleared at its start,
    /// like the setup container, and a helper's labels tie it to its database.
    /// The narrow DP20 rule runs when the admission reads the lease as active: this places with that flag.
    async fn place_flagged(
        engine: &FakeEngine,
        st: &SecretStore,
        path: &DatabasePath<'_>,
        lease: &str,
        tenant: TenantAccount,
        now: u64,
        active: bool,
    ) -> Result<Option<(PgInstance, EpochFence<String>)>, PgError> {
        crate::caller::place_with_material(
            engine,
            st,
            path,
            Some(&block()),
            lease,
            None,
            LEASE_END,
            active,
            [0x39u8; 32],
            tenant,
            now,
            &tenant_files(),
        )
        .await
    }

    /// DP20 (narrow): a withdrawn database with nothing of it left is placed again under an active lease.
    #[tokio::test]
    async fn dp39_a_withdrawn_database_is_placed_again_when_nothing_is_left_and_the_lease_is_active(
    ) {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp39-a");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([39u8; 32]);
        let lease = "lease-dp39a";
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            lease,
            LEASE_END,
            [0x39u8; 32],
            tenant,
            1,
        )
        .await
        .expect("first placement");
        withdraw(&engine, &st, &path_on(&state, &e, &a), &tenant, lease)
            .await
            .expect("the withdraw");
        // The first placement left a volume, so remove it as a never-ran withdraw would have.
        engine.volumes.lock().unwrap().clear();
        let again = place_flagged(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            lease,
            tenant,
            2,
            true,
        )
        .await;
        assert!(again.is_ok(), "placed again: {:?}", again.err());
    }

    /// DP20 (narrow): a withdrawn database gave its slot back, so placing it again needs a free one.
    #[tokio::test]
    async fn dp39_g_a_withdrawn_database_is_not_placed_again_beyond_max_workloads() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp39-g");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([46u8; 32]);
        let other = TenantAccount::from_committed_lease([47u8; 32]);
        let mut path = path_on(&state, &e, &a);
        path.max_workloads = 1;
        place_flagged(&engine, &st, &path, "lease-dp39g", tenant, 1, true)
            .await
            .expect("first placement");
        withdraw(&engine, &st, &path, &tenant, "lease-dp39g")
            .await
            .expect("the withdraw");
        engine.volumes.lock().unwrap().clear();
        // Another customer takes the only slot meanwhile.
        place_flagged(&engine, &st, &path, "lease-other", other, 2, true)
            .await
            .expect("the slot is free");
        let again = place_flagged(&engine, &st, &path, "lease-dp39g", tenant, 3, true).await;
        assert!(again.is_err(), "no slot is free: not placed again");
        withdraw(&engine, &st, &path, &other, "lease-other")
            .await
            .expect("the other one goes");
        engine.volumes.lock().unwrap().clear();
        let again = place_flagged(&engine, &st, &path, "lease-dp39g", tenant, 4, true).await;
        assert!(again.is_ok(), "a slot is free again: {:?}", again.err());
    }

    /// DP20 (narrow): the same withdrawn database is not placed again when the lease is not active.
    #[tokio::test]
    async fn dp39_b_a_withdrawn_database_is_not_placed_again_when_the_lease_is_not_active() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp39-b");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([40u8; 32]);
        let lease = "lease-dp39b";
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            lease,
            LEASE_END,
            [0x39u8; 32],
            tenant,
            1,
        )
        .await
        .expect("first placement");
        withdraw(&engine, &st, &path_on(&state, &e, &a), &tenant, lease)
            .await
            .expect("the withdraw");
        engine.volumes.lock().unwrap().clear();
        let again = place_flagged(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            lease,
            tenant,
            2,
            false,
        )
        .await;
        assert!(again.is_err(), "not placed again without an active lease");
    }

    /// DP20 and FS26: a withdrawn database whose secret material is still on disk is already placed, not placed
    /// again, even under an active lease.
    #[tokio::test]
    async fn dp39_c_a_withdrawn_database_with_secret_material_left_is_not_placed_again() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp39-c");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([41u8; 32]);
        let lease = "lease-dp39c";
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            lease,
            LEASE_END,
            [0x39u8; 32],
            tenant,
            1,
        )
        .await
        .expect("first placement");
        withdraw(&engine, &st, &path_on(&state, &e, &a), &tenant, lease)
            .await
            .expect("the withdraw");
        engine.volumes.lock().unwrap().clear();
        let id = database_key(&tenant, lease);
        st.materialize_with(
            &crate::database_secret_key(id),
            &[SecretFile {
                name: "left".to_string(),
                value: b"left-over".to_vec(),
            }],
            &[],
        )
        .expect("secret material left behind");
        let again = place_flagged(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            lease,
            tenant,
            2,
            true,
        )
        .await;
        assert!(again.is_err(), "secret material left: already placed");
    }

    /// DP20 (narrow): a withdrawn database whose record still names a serving container is not placed again.
    #[tokio::test]
    async fn dp39_d_a_withdrawn_database_with_a_stored_container_id_is_not_placed_again() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp39-d");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([42u8; 32]);
        let lease = "lease-dp39d";
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            lease,
            LEASE_END,
            [0x39u8; 32],
            tenant,
            1,
        )
        .await
        .expect("first placement");
        withdraw(&engine, &st, &path_on(&state, &e, &a), &tenant, lease)
            .await
            .expect("the withdraw");
        engine.volumes.lock().unwrap().clear();
        let id = crate::database_secret_key(database_key(&tenant, lease));
        let mut rec = state.workload(&id).unwrap();
        rec.container_id = Some("still-named".to_string());
        state.store_workload(&rec).unwrap();
        let again = place_flagged(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            lease,
            tenant,
            2,
            true,
        )
        .await;
        assert!(again.is_err(), "a stored container id: already placed");
    }

    /// DP20 (narrow): a withdrawn database whose volume still holds data is not placed again.
    #[tokio::test]
    async fn dp39_e_a_withdrawn_database_with_its_volume_left_is_not_placed_again() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("dp39-e");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([43u8; 32]);
        let lease = "lease-dp39e";
        // The database ran, so its withdraw keeps the volume: the volume may hold data.
        let _ = placed_and_running(&engine, &st, &path_on(&state, &e, &a), tenant, lease, 7).await;
        withdraw(&engine, &st, &path_on(&state, &e, &a), &tenant, lease)
            .await
            .expect("the withdraw");
        // The volume is left in place: it may hold data.
        let again = place_flagged(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            lease,
            tenant,
            2,
            true,
        )
        .await;
        assert!(
            again.is_err(),
            "a volume with data is kept: not placed again"
        );
    }

    /// DP20 (narrow), stop test: a stop at each engine step of the placement after a never-ran withdraw, then a
    /// fresh start. The fresh start ends in a placed database or a clean refusal, never a panic or a second copy.
    #[test]
    fn dp39_f_a_stop_in_the_placement_after_a_withdraw_ends_in_one_database_or_a_clean_refusal() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tenant = TenantAccount::from_committed_lease([45u8; 32]);
        let lease = "lease-dp39f";
        let mut crashed_runs = 0usize;
        let mut n = 1usize;
        loop {
            let dir = std::env::temp_dir().join(format!("pgdb-dp39f-{}", Uuid::new_v4()));
            let engine = FakeEngine::default();
            let st = store(&format!("dp39f-{n}"));
            let (e, a) = (live_epoch(), policy_on());
            let state = Arc::new(LocalState::open(&dir).expect("state"));
            rt.block_on(place(
                &engine,
                &st,
                &path_on(&state, &e, &a),
                Some(&block()),
                lease,
                LEASE_END,
                [0x39u8; 32],
                tenant,
                1,
            ))
            .expect("first placement");
            rt.block_on(withdraw(
                &engine,
                &st,
                &path_on(&state, &e, &a),
                &tenant,
                lease,
            ))
            .expect("the withdraw");
            engine.volumes.lock().unwrap().clear();
            engine.steps.store(0, std::sync::atomic::Ordering::SeqCst);
            engine
                .crash_at
                .store(n, std::sync::atomic::Ordering::SeqCst);
            let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                rt.block_on(place_flagged(
                    &engine,
                    &st,
                    &path_on(&state, &e, &a),
                    lease,
                    tenant,
                    2,
                    true,
                ))
            }));
            drop(state);
            if second.is_ok() {
                assert!(
                    engine.steps.load(std::sync::atomic::Ordering::SeqCst) < n,
                    "a run that is not stopped ends before the stop point"
                );
                break;
            }
            crashed_runs += 1;
            // A fresh start with no stop: one placed database, or a clean refusal. Never a panic.
            engine
                .crash_at
                .store(0, std::sync::atomic::Ordering::SeqCst);
            let state = Arc::new(LocalState::open(&dir).expect("state"));
            let _ = rt.block_on(place_flagged(
                &engine,
                &st,
                &path_on(&state, &e, &a),
                lease,
                tenant,
                3,
                true,
            ));
            let _ = std::fs::remove_dir_all(&dir);
            n += 1;
            assert!(n < 200, "the stop test ends");
        }
        assert!(crashed_runs > 0, "the loop stopped at least one run");
    }

    /// FS25: a database served again from its kept volume is not counted as created by this delivery, so a
    /// failed attach does not run a withdraw that would wipe its data.
    #[tokio::test]
    async fn fs25_a_database_served_again_from_its_kept_volume_is_not_created_here() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("fs25-a");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([44u8; 32]);
        let lease = "lease-fs25a";
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            lease,
            LEASE_END,
            [0x25u8; 32],
            tenant,
            1,
        )
        .await
        .expect("first placement");
        let id = crate::database_secret_key(database_key(&tenant, lease));
        let mut rec = state.workload(&id).unwrap();
        rec.container_id = None;
        state.store_workload(&rec).unwrap();
        let (instance, _) = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            lease,
            LEASE_END,
            [0x25u8; 32],
            tenant,
            2,
        )
        .await
        .expect("served again")
        .expect("an instance");
        assert!(
            instance.recovered,
            "a database served from its kept volume is recovered, not created here"
        );
    }

    #[tokio::test]
    async fn fs18_leftover_marker_and_diagnostic_containers_are_cleared_at_the_start() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_outlives.store(true, Ordering::SeqCst);
        engine.inspect_silent.store(true, Ordering::SeqCst);
        let st = store("fs18");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([26u8; 32]);
        let _ = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-fs18",
            LEASE_END,
            [0x26u8; 32],
            tenant,
            1,
        )
        .await;
        let id = crate::database_secret_key(database_key(&tenant, "lease-fs18"));
        let uuid = id.trim_start_matches("pgdb-").to_string();
        engine
            .extra_setup
            .lock()
            .unwrap()
            .push(agent_executor::SetupContainer {
                id: "marker-check-1".into(),
                name: format!("openinfra-pgmarker-check-{uuid}"),
                workload: id.clone(),
            });
        engine
            .extra_setup
            .lock()
            .unwrap()
            .push(agent_executor::SetupContainer {
                id: "diag-1".into(),
                name: format!("openinfra-pgdiag-{uuid}"),
                workload: id.clone(),
            });
        engine.inspect_silent.store(false, Ordering::SeqCst);
        let removed = crate::setup_cleanup::clear_unfinished_setups(&engine, &state)
            .await
            .expect("cleared");
        assert!(
            removed.contains(&"marker-check-1".to_string()),
            "{removed:?}"
        );
        assert!(removed.contains(&"diag-1".to_string()), "{removed:?}");
    }

    /// FS18: a marker helper names its database in its workload label, so the start can tie it to its record.
    #[test]
    fn fs18_a_marker_helper_carries_its_databases_labels() {
        let uuid = "00000000-0000-4000-8000-000000000001";
        let spec = crate::marker::check_spec(
            "postgres:18",
            "vol",
            std::path::PathBuf::from("/tmp/x"),
            &format!("openinfra-pgmarker-check-{uuid}"),
            "999:999",
            agent_executor::DiskQuota {
                container_bytes: 1 << 30,
                volume_bytes: 1 << 30,
            },
        );
        assert_eq!(
            spec.labels.get("openinfra.kind").map(String::as_str),
            Some("managed-postgres")
        );
        assert_eq!(
            spec.labels.get("openinfra.workload").map(String::as_str),
            Some(format!("pgdb-{uuid}").as_str())
        );
    }

    /// A setup container with no record of this Agent is left alone.
    #[tokio::test]
    async fn a_setup_container_with_no_record_is_left_alone() {
        let state = real_state();
        let engine = FakeEngine::default();
        let uuid = uuid::Uuid::new_v4();
        engine
            .extra_setup
            .lock()
            .unwrap()
            .push(agent_executor::SetupContainer {
                id: "other-1".into(),
                name: format!("openinfra-pgsetup-{uuid}"),
                workload: format!("pgdb-{uuid}"),
            });
        let removed = crate::setup_cleanup::clear_unfinished_setups(&engine, &state)
            .await
            .expect("cleared");
        assert!(removed.is_empty());
        assert!(!engine
            .removed_ids
            .lock()
            .unwrap()
            .contains(&"other-1".to_string()));
    }

    /// A container whose database completed is not an unfinished setup: it is left alone, and so is one
    /// whose name does not tie it to its workload.
    #[tokio::test]
    async fn a_complete_database_and_a_mismatched_name_are_left_alone() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("fs11-complete");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-k2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        let workload = crate::database_secret_key(database_key(&tenant, "lease-k2"));
        let uuid = database_key(&tenant, "lease-k2").to_string();
        engine
            .extra_setup
            .lock()
            .unwrap()
            .push(agent_executor::SetupContainer {
                id: "complete-1".into(),
                name: format!("openinfra-pgsetup-{uuid}"),
                workload: workload.clone(),
            });
        engine
            .extra_setup
            .lock()
            .unwrap()
            .push(agent_executor::SetupContainer {
                id: "name-1".into(),
                name: "openinfra-pgsetup-somethingelse".into(),
                workload,
            });
        let removed = crate::setup_cleanup::clear_unfinished_setups(&engine, &state)
            .await
            .expect("cleared");
        assert!(removed.is_empty(), "{removed:?}");
    }

    /// A setup container that stays running after its stop is kept, and the call refuses.
    #[tokio::test]
    async fn a_setup_container_not_confirmed_stopped_is_kept() {
        let state = real_state();
        let engine = FakeEngine::default();
        let uuid = uuid::Uuid::new_v4();
        let workload = format!("pgdb-{uuid}");
        let st = store("fs11-running");
        let _ = st;
        engine
            .extra_setup
            .lock()
            .unwrap()
            .push(agent_executor::SetupContainer {
                id: "stuck-1".into(),
                name: format!("openinfra-pgsetup-{uuid}"),
                workload: workload.clone(),
            });
        state
            .note_setup_started(&workload, &TEST_GENESIS, 1)
            .unwrap();
        engine.report_running.store(true, Ordering::SeqCst);
        let result = crate::setup_cleanup::clear_unfinished_setups(&engine, &state).await;
        match result {
            Err(PgError::Refused(reason)) => {
                assert!(reason.contains("confirmed stopped"), "{reason}")
            }
            other => panic!("expected a refusal, got {:?}", other.map(|v| v.len())),
        }
        assert!(!engine
            .removed_ids
            .lock()
            .unwrap()
            .contains(&"stuck-1".to_string()));
    }

    /// data with no record that names it is kept. A placement with a new state never creates over it.
    #[tokio::test]
    async fn a_volume_no_record_names_is_kept_and_not_wiped() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("fs12");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-f12",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        let volumes = engine.volumes.lock().unwrap().clone();
        assert!(!volumes.is_empty());
        // The Agent's state is lost: a new state names no database, and the volume is still there.
        let lost = real_state();
        engine.calls.lock().unwrap().clear();
        let again = place(
            &engine,
            &st,
            &path_on(&lost, &e, &a),
            Some(&block()),
            "lease-f12",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        match again {
            Err(PgError::Refused(reason)) => assert!(reason.contains("kept"), "{reason}"),
            other => panic!("expected a refusal, got {:?}", other.map(|o| o.is_some())),
        }
        assert_eq!(wipes(&engine), 0, "nothing is wiped");
        assert!(
            creates(&engine).is_empty(),
            "nothing is created: {:?}",
            creates(&engine)
        );
        assert_eq!(*engine.volumes.lock().unwrap(), volumes, "the data is kept");
    }

    /// a setup run that cannot be confirmed stopped keeps its volume; the failure cleans nothing up.
    #[tokio::test]
    async fn a_setup_not_confirmed_stopped_keeps_its_volume() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_outlives.store(true, Ordering::SeqCst);
        engine.inspect_silent.store(true, Ordering::SeqCst);
        let st = store("fs11");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let result = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-f11",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        match result {
            Err(PgError::Refused(reason)) => {
                assert!(reason.contains("confirmed stopped"), "{reason}")
            }
            other => panic!("expected a refusal, got {:?}", other.map(|o| o.is_some())),
        }
        assert_eq!(
            wipes(&engine),
            0,
            "the volume is not removed while the run may still write"
        );
        assert!(
            !engine.volumes.lock().unwrap().is_empty(),
            "the volume is kept"
        );
        let id = crate::database_secret_key(database_key(&tenant, "lease-f11"));
        assert!(
            state.setup_record(&id).unwrap().is_some(),
            "the setup record stays"
        );
    }

    /// after one failed setup the volume and its record are gone. A retry sets up again, and
    /// nothing creates a volume before the setup does: the marker is not read from a missing volume.
    #[tokio::test]
    async fn a_failed_setup_is_set_up_again_by_a_retry() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_exit.store(1, Ordering::SeqCst);
        engine.marker_exit.store(3, Ordering::SeqCst);
        let st = store("fs13");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let _ = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-f13",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        let id = crate::database_secret_key(database_key(&tenant, "lease-f13"));
        assert!(
            state.setup_record(&id).unwrap().is_none(),
            "the record goes with the volume"
        );
        engine.setup_exit.store(0, Ordering::SeqCst);
        engine.marker_exit.store(0, Ordering::SeqCst);
        engine.calls.lock().unwrap().clear();
        let retry = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-f13",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(retry.is_ok(), "set up again: {:?}", retry.err());
        assert_eq!(
            creates(&engine).first().map(String::as_str),
            Some("create_setup"),
            "{:?}",
            creates(&engine)
        );
        assert_eq!(wipes(&engine), 0, "nothing was there to wipe");
    }

    #[tokio::test]
    async fn a_matching_marker_serves_from_the_kept_secrets_on_restart() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.marker_exit.store(1, Ordering::SeqCst);
        // The data stays, as after a crash: the failed placement's own cleanup is refused.
        engine.wipes_refused.store(true, Ordering::SeqCst);
        let st = store("crash-serve");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-s1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_err(), "the marker was not written");
        // The failed placement erased the secrets; the kept ones are put back as a crash would leave them.
        let secrets_id = crate::database_secret_key(database_key(&tenant, "lease-s1"));
        st.materialize_with(
            &secrets_id,
            &[agent_api::proto::SecretFile {
                name: "kept".into(),
                value: b"x".to_vec(),
            }],
            &[],
        )
        .expect("kept secrets");
        engine.marker_exit.store(0, Ordering::SeqCst);
        *engine.check_exit.lock().unwrap() = Some(0);
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-s1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(second.is_ok(), "served: {:?}", second.err());
        assert!(
            !creates(&engine).contains(&"create_setup".to_string()),
            "{:?}",
            creates(&engine)
        );
        assert!(
            state
                .setup_record(&secrets_id)
                .unwrap()
                .expect("a record")
                .complete
        );
    }

    #[tokio::test]
    async fn a_matching_marker_without_its_secrets_is_refused() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.marker_exit.store(1, Ordering::SeqCst);
        // The data stays, as after a crash: the failed placement's own cleanup is refused.
        engine.wipes_refused.store(true, Ordering::SeqCst);
        let st = store("crash-serve-gone");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let _ = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-s2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        engine.marker_exit.store(0, Ordering::SeqCst);
        *engine.check_exit.lock().unwrap() = Some(0);
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-s2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        match second {
            Err(PgError::Refused(reason)) => {
                assert!(reason.contains("secrets are gone"), "{reason}")
            }
            other => panic!("expected a refusal, got {:?}", other.map(|o| o.is_some())),
        }
        assert!(
            creates(&engine).iter().all(|c| c == "create_marker"),
            "{:?}",
            creates(&engine)
        );
    }

    #[tokio::test]
    async fn a_crash_after_the_wipe_sets_up_again_without_a_second_wipe() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_exit.store(1, Ordering::SeqCst);
        engine.marker_exit.store(3, Ordering::SeqCst);
        let st = store("wipe-crash");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-w1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_err());
        // The first placement's error path removed the volume: the data is gone, the record is started.
        engine.setup_exit.store(0, Ordering::SeqCst);
        engine.marker_exit.store(0, Ordering::SeqCst);
        *engine.check_exit.lock().unwrap() = Some(3);
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-w1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(second.is_ok(), "set up again: {:?}", second.err());
        assert_eq!(
            wipes(&engine),
            0,
            "nothing is wiped when the data is already gone"
        );
        assert!(creates(&engine).contains(&"create_setup".to_string()));
        let id = crate::database_secret_key(database_key(&tenant, "lease-w1"));
        assert!(state.setup_record(&id).unwrap().expect("a record").complete);
    }

    #[tokio::test]
    async fn a_refused_wipe_keeps_the_volume_and_sets_nothing_up() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_exit.store(1, Ordering::SeqCst);
        engine.marker_exit.store(3, Ordering::SeqCst);
        // The first placement's own cleanup is refused too, so the volume with its data stays.
        engine.wipes_refused.store(true, Ordering::SeqCst);
        let st = store("wipe-refused");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-w2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_err());
        let volume_before = engine.volumes.lock().unwrap().clone();
        assert!(!volume_before.is_empty(), "the data is still on the volume");
        engine.setup_exit.store(0, Ordering::SeqCst);
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-w2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        match second {
            Err(PgError::Refused(reason)) => assert!(reason.contains("kept"), "{reason}"),
            other => panic!("expected a refusal, got {:?}", other.map(|o| o.is_some())),
        }
        assert_eq!(
            *engine.volumes.lock().unwrap(),
            volume_before,
            "the volume is kept"
        );
        assert!(
            !creates(&engine).contains(&"create_setup".to_string()),
            "nothing is set up: {:?}",
            creates(&engine)
        );
        let id = crate::database_secret_key(database_key(&tenant, "lease-w2"));
        assert!(!state.setup_record(&id).unwrap().expect("a record").complete);
    }

    #[tokio::test]
    async fn an_unreadable_marker_is_never_a_wipe() {
        for (case, check) in [
            ("unknown", 7i64),
            ("timed out", i64::MIN),
            ("engine failed", i64::MIN + 1),
        ] {
            let state = real_state();
            let engine = FakeEngine::default();
            engine.setup_exit.store(1, Ordering::SeqCst);
            engine.marker_exit.store(3, Ordering::SeqCst);
            engine.wipes_refused.store(true, Ordering::SeqCst);
            let st = store(&format!("unreadable-{check}"));
            let (e, a) = (live_epoch(), policy_on());
            let tenant = TenantAccount::from_committed_lease([7u8; 32]);
            let lease = format!("lease-u-{check}");
            let _ = place(
                &engine,
                &st,
                &path_on(&state, &e, &a),
                Some(&block()),
                &lease,
                LEASE_END,
                [0x33u8; 32],
                tenant,
                1,
            )
            .await;
            let volume_before = engine.volumes.lock().unwrap().clone();
            engine.wipes_refused.store(false, Ordering::SeqCst);
            engine.setup_exit.store(0, Ordering::SeqCst);
            *engine.check_exit.lock().unwrap() = Some(check);
            engine.calls.lock().unwrap().clear();
            let second = place(
                &engine,
                &st,
                &path_on(&state, &e, &a),
                Some(&block()),
                &lease,
                LEASE_END,
                [0x33u8; 32],
                tenant,
                2,
            )
            .await;
            assert!(
                matches!(second, Err(PgError::Refused(_)) | Err(PgError::Engine(_))),
                "{case}: refused"
            );
            assert_eq!(wipes(&engine), 0, "{case}: no wipe");
            assert_eq!(
                *engine.volumes.lock().unwrap(),
                volume_before,
                "{case}: the volume is kept"
            );
            assert!(
                !creates(&engine).contains(&"create_setup".to_string()),
                "{case}: nothing set up"
            );
        }
    }

    #[tokio::test]
    async fn data_without_a_setup_record_is_never_wiped() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.setup_exit.store(1, Ordering::SeqCst);
        engine.marker_exit.store(3, Ordering::SeqCst);
        engine.wipes_refused.store(true, Ordering::SeqCst);
        let st = store("no-record");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let _ = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-n1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        let volume_before = engine.volumes.lock().unwrap().clone();
        let id = crate::database_secret_key(database_key(&tenant, "lease-n1"));
        state.forget_setup_record(&id).unwrap();
        engine.wipes_refused.store(false, Ordering::SeqCst);
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-n1",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        match second {
            Err(PgError::Refused(reason)) => assert!(reason.contains("kept"), "{reason}"),
            other => panic!("expected a refusal, got {:?}", other.map(|o| o.is_some())),
        }
        assert_eq!(wipes(&engine), 0);
        assert_eq!(
            *engine.volumes.lock().unwrap(),
            volume_before,
            "the data is kept"
        );
    }

    #[tokio::test]
    async fn a_completed_database_is_never_wiped_even_without_its_marker() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("completed-served");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c9",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        // The marker is gone from the volume (it reads absent).
        engine.marker_exit.store(3, Ordering::SeqCst);
        *engine.check_exit.lock().unwrap() = Some(3);
        let volume_before = engine.volumes.lock().unwrap().clone();
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c9",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(
            matches!(second, Err(PgError::AlreadyPlaced)),
            "{:?}",
            second.err()
        );
        assert_eq!(wipes(&engine), 0);
        assert!(
            creates(&engine).is_empty(),
            "nothing is created or checked: {:?}",
            creates(&engine)
        );
        assert_eq!(*engine.volumes.lock().unwrap(), volume_before);
    }

    /// Crash after the setup and before the marker: the marker helper says another database owns the
    /// volume. Restart refuses, keeps the volume and creates nothing.
    #[tokio::test]
    async fn a_marker_that_names_another_database_is_refused_on_restart() {
        let state = real_state();
        let engine = FakeEngine::default();
        engine.marker_exit.store(1, Ordering::SeqCst);
        // The data stays, as after a crash: the failed placement's own cleanup is refused.
        engine.wipes_refused.store(true, Ordering::SeqCst);
        let st = store("crash-marker");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        let first = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await;
        assert!(first.is_err(), "no marker: nothing is served");
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c2",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        match second {
            Err(PgError::Refused(reason)) => assert!(reason.contains("kept"), "{reason}"),
            other => panic!(
                "expected a refusal on restart, got {:?}",
                other.map(|o| o.is_some())
            ),
        }
        assert!(
            creates(&engine).iter().all(|c| c == "create_marker"),
            "{:?}",
            creates(&engine)
        );
    }

    /// Crash after the record says complete: the restart is the existing "already placed" answer, and
    /// no container is created again.
    #[tokio::test]
    async fn a_completed_placement_is_not_placed_again_on_restart() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("crash-complete");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c3",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        engine.calls.lock().unwrap().clear();
        let second = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-c3",
            LEASE_END,
            [0x33u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(matches!(second, Err(PgError::AlreadyPlaced)));
        assert!(creates(&engine).is_empty(), "{:?}", creates(&engine));
    }

    /// ADR-058, switch off: a held database is served only while the fence allows its writer. A fence
    /// that names another writer refuses the held lease too, before anything is served or created.
    #[tokio::test]
    async fn a_held_database_is_not_served_while_the_fence_names_another_writer() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("held-fenced");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([8u8; 32]);
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-held-fence",
            LEASE_END,
            [0x34u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        engine.calls.lock().unwrap().clear();
        let other_writer = Epoch(Ok(Observation {
            epoch: 4,
            writer: "agent-b".into(),
            finalized_height: 11,
        }));
        let fenced = place(
            &engine,
            &st,
            &path_on(&state, &other_writer, &a),
            Some(&block()),
            "lease-held-fence",
            LEASE_END,
            [0x34u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(matches!(fenced, Err(PgError::Fenced(_))), "{fenced:?}");
        assert!(creates(&engine).is_empty(), "{:?}", creates(&engine));
    }

    /// ADR-058, switch off: a held database whose container is not running is served from its record
    /// and placed again by nothing here: no container is created for it. (The fake engine cannot yet
    /// report a missing container, so this asserts the record path only.)
    #[tokio::test]
    async fn a_held_database_is_served_from_its_record_and_nothing_is_created() {
        let state = real_state();
        let engine = FakeEngine::default();
        let st = store("held-served");
        let (e, a) = (live_epoch(), policy_on());
        let tenant = TenantAccount::from_committed_lease([9u8; 32]);
        place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-held-served",
            LEASE_END,
            [0x35u8; 32],
            tenant,
            1,
        )
        .await
        .expect("placed")
        .expect("a database");
        engine.calls.lock().unwrap().clear();
        let again = place(
            &engine,
            &st,
            &path_on(&state, &e, &a),
            Some(&block()),
            "lease-held-served",
            LEASE_END,
            [0x35u8; 32],
            tenant,
            2,
        )
        .await;
        assert!(matches!(again, Err(PgError::AlreadyPlaced)), "{again:?}");
        assert!(creates(&engine).is_empty(), "{:?}", creates(&engine));
    }
}

/// The placement tests place a database with the tenant's three files, as a sealed spec does.
#[allow(clippy::too_many_arguments)]
async fn place(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    path: &crate::caller::DatabasePath<'_>,
    block: Option<&agent_api::proto::DatabaseBlock>,
    lease_id: &str,
    lease_end: i64,
    resource_hash: [u8; 32],
    tenant: TenantAccount,
    now_ms: u64,
) -> Result<Option<(PgInstance, agent_core::epoch_fence::EpochFence<String>)>, PgError> {
    crate::caller::place_with_material(
        engine,
        store,
        path,
        block,
        lease_id,
        None,
        lease_end,
        true,
        resource_hash,
        tenant,
        now_ms,
        &tenant_files(),
    )
    .await
}

/// `place` with the real files (a certificate and key the server can load), for the real-daemon tests.
#[allow(clippy::too_many_arguments)]
async fn place_real(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    path: &crate::caller::DatabasePath<'_>,
    block: Option<&agent_api::proto::DatabaseBlock>,
    lease_id: &str,
    lease_end: i64,
    resource_hash: [u8; 32],
    tenant: TenantAccount,
    now_ms: u64,
) -> Result<Option<(PgInstance, agent_core::epoch_fence::EpochFence<String>)>, PgError> {
    crate::caller::place_with_material(
        engine,
        store,
        path,
        block,
        lease_id,
        None,
        lease_end,
        true,
        resource_hash,
        tenant,
        now_ms,
        &real_tenant_files("pw-real"),
    )
    .await
}

/// The tenant's three files, real ones: a self-signed Ed25519 certificate and its key (PKCS#8 v1), and the
/// SCRAM verifier of the password. A real server reads them, so the real-path test uses these.
///
/// The certificate and key are the server identity the test blocks pin (`server_identity()`): the placement
/// checks the certificate against the block's `server_key` (#1735), so a fresh certificate here would be refused.
fn real_tenant_files(password: &str) -> Vec<SecretFile> {
    let (cert_pem, key_pem, _) = server_identity();
    let verifier = crate::rotate::scram_verifier(password, &[7u8; 16], 4096).expect("verifier");
    vec![
        SecretFile {
            name: crate::SERVER_CERT_NAME.to_string(),
            value: cert_pem.clone(),
        },
        SecretFile {
            name: crate::SERVER_KEY_NAME.to_string(),
            value: key_pem.clone(),
        },
        SecretFile {
            name: crate::SCRAM_VERIFIER_NAME.to_string(),
            value: verifier.into_bytes(),
        },
    ]
}

/// One real server identity for the caller tests: a self-signed Ed25519 certificate, its key (PKCS#8 v1)
/// and the pin the signed block carries (SHA-256 of the certificate's public key, DR5).
fn server_identity() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static IDENTITY: std::sync::OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    IDENTITY.get_or_init(|| {
        use sha2::{Digest, Sha256};
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        params.is_ca = rcgen::IsCa::NoCa;
        let cert = params.self_signed(&key).expect("cert");
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).expect("parse");
        let pin = Sha256::digest(parsed.public_key().raw).to_vec();
        (
            cert.pem().into_bytes(),
            crate::ca::pkcs8_v1_pem(&key).expect("key pem").into_bytes(),
            pin,
        )
    })
}

/// The pin a signed block carries for this certificate (SHA-256 of its public key).
fn pin_of(cert_pem: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem).expect("pem");
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).expect("cert");
    Sha256::digest(cert.public_key().raw).to_vec()
}

/// The tenant's three files, as the sealed spec carries them.
const TEST_GENESIS: [u8; 32] = [7u8; 32];
const TENANT_VERIFIER: &str = "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0c2FsdA==$c3RvcmVkLWtleS1ieXRlcy1oZXJlLXh4eHh4eHh4eHg=:c2VydmVyLWtleS1ieXRlcy1oZXJlLXh4eHh4eHh4eHg=";

fn tenant_files() -> Vec<SecretFile> {
    [
        (crate::SERVER_CERT_NAME, server_identity().0.clone()),
        (crate::SERVER_KEY_NAME, server_identity().1.clone()),
        (
            crate::SCRAM_VERIFIER_NAME,
            TENANT_VERIFIER.as_bytes().to_vec(),
        ),
    ]
    .into_iter()
    .map(|(name, value)| SecretFile {
        name: name.to_string(),
        value,
    })
    .collect()
}

#[tokio::test]
async fn the_tenant_files_reach_the_mount_and_the_server_key_is_0400_owned_by_the_image_user() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let engine = FakeEngine::default();
    let st = store("material");
    let s = spec();
    provision_with_material(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
    )
    .await
    .unwrap();
    let dir = st.dir_for(&database_secret_key(s.workload_id));
    assert_eq!(
        std::fs::read(dir.join(crate::SERVER_CERT_NAME)).unwrap(),
        server_identity().0
    );
    assert_eq!(
        std::fs::read(dir.join(crate::SCRAM_VERIFIER_NAME)).unwrap(),
        TENANT_VERIFIER.as_bytes()
    );
    let key = std::fs::metadata(dir.join(crate::SERVER_KEY_NAME)).unwrap();
    assert_eq!(key.permissions().mode() & 0o777, 0o400);
    // The fake engine reports the postgres user as 999 (see `image_user_uid` above).
    assert_eq!(key.uid(), fake_server_uid());
}

#[tokio::test]
async fn a_database_without_its_three_files_or_with_another_name_is_not_created() {
    let engine = FakeEngine::default();
    let mut missing = tenant_files();
    missing.pop();
    let st = store("missing");
    let s = spec();
    assert!(
        provision_with_material(&engine, &st, &s, "pw", &good_placement(), &missing)
            .await
            .is_err()
    );
    let mut extra = tenant_files();
    extra.push(SecretFile {
        name: "anything.txt".to_string(),
        value: b"x".to_vec(),
    });
    assert!(
        provision_with_material(&engine, &st, &s, "pw", &good_placement(), &extra)
            .await
            .is_err()
    );
    assert!(engine.created.lock().unwrap().is_empty());
}

/// The start loop's tests. The finalized chain is a fake that reads one
/// lease record and a fixed head, through the production decoder.
mod start_pass_tests {
    use super::*;
    use crate::epoch_source::{EpochBoard, PgDatabaseAdmission, START_ATTEMPTS};
    use agent_chain::codec::{Lease, LeaseState};
    use agent_chain::verifier::{
        ChainVerifier, ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
    };
    use agent_core::local_state::{LocalState, WorkloadPhase, WorkloadRecord, WorkloadRuntime};
    use agent_core::ExecutorSettings;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    struct LeaseChain {
        lease: Option<Lease>,
        head: u64,
        fail: bool,
        /// DP50: a read that never answers, as a silent node does.
        hang: bool,
    }

    #[async_trait]
    impl ChainVerifier for LeaseChain {
        fn source_name(&self) -> &'static str {
            "lease-test"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, agent_chain::ChainError> {
            Ok(FinalizedHead {
                hash: [7; 32],
                number: self.head,
            })
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, agent_chain::ChainError> {
            Ok(RuntimeVersionInfo {
                spec_version: 1,
                transaction_version: 1,
            })
        }
        async fn lag_status(&self) -> Result<LagStatus, agent_chain::ChainError> {
            Ok(LagStatus {
                finalized: self.finalized_head().await?,
                announced: None,
                finalized_head_stale: None,
            })
        }
        async fn read_storage_finalized(
            &self,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, agent_chain::ChainError> {
            if self.hang {
                std::future::pending::<()>().await;
            }
            if self.fail {
                return Err(agent_chain::ChainError::NotSynced("reads disabled".into()));
            }
            if key != agent_chain::codec::leases_storage_key(7).as_slice() {
                return Ok(None);
            }
            Ok(self.lease.as_ref().map(|lease| lease.encode()))
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, agent_chain::ChainError> {
            Ok(Vec::new())
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], agent_chain::ChainError> {
            Ok([0; 32])
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, agent_chain::ChainError> {
            Ok(0)
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), agent_chain::ChainError> {
            Ok(())
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            ExpectedRuntimeVersion {
                spec_version: 1,
                transaction_version: 1,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            5
        }
        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(60)
        }
    }

    fn active_lease(end: u32) -> Lease {
        Lease {
            provider: [1; 32],
            consumer: [2; 32],
            resource_hash: [3; 32],
            start: 1,
            end,
            state: LeaseState::Active,
        }
    }

    const DATABASE_ID: &str = "pgdb-6f1d2c3e-0000-4000-8000-000000000001";

    struct Harness {
        engine: Arc<FakeEngine>,
        admission: PgDatabaseAdmission,
        state: Arc<LocalState>,
        _dir: std::path::PathBuf,
    }

    /// A database record that the start loop may start: running phase, container down, lease 7,
    /// and the material files in its mount.
    fn harness(chain: LeaseChain) -> Harness {
        let dir =
            std::path::PathBuf::from("/dev/shm").join(format!("pgdb-state-{}", Uuid::new_v4()));
        let state = Arc::new(LocalState::open(&dir).expect("open state"));
        let st = store("start-pass");
        let secrets = st.dir_for(DATABASE_ID);
        std::fs::create_dir_all(&secrets).unwrap();
        for name in [
            crate::rules::PASSWORD_SECRET_NAME,
            crate::rules::SERVER_CERT_NAME,
            crate::rules::SERVER_KEY_NAME,
            crate::rules::DATABASE_CA_NAME,
        ] {
            std::fs::write(secrets.join(name), b"x").unwrap();
        }
        // The access file is a real one: a start checks its backup line against the subnet Docker gives.
        std::fs::write(
            secrets.join(crate::rules::HBA_FILE_NAME),
            crate::hba_conf("tenantdb", "tenant_app", "10.210.0.0/16").unwrap(),
        )
        .unwrap();
        let record = WorkloadRecord {
            chain: None,
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: DATABASE_ID.to_string(),
            lease_id: "7".to_string(),
            image: DIGEST.to_string(),
            spec_hash: [1; 32],
            container_id: Some("c-1".to_string()),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
        };
        state.reserve_workload(&record, 10).expect("reserve record");
        state.store_workload(&record).expect("store record");
        let engine = Arc::new(FakeEngine::default());
        let admission = PgDatabaseAdmission {
            engine: engine.clone(),
            store: st,
            chain: None,
            genesis: [0; 32],
            board: Arc::new(EpochBoard::new()),
            operations: Arc::new(tokio::sync::Mutex::new(())),
            me: "0xagent-a".to_string(),
            enabled: true,
            container_bytes: 1024 * 1024,
            max_staleness_ms: 60_000,
            policy: Arc::new(
                agent_executor::policy_for_tests(&ExecutorSettings {
                    tenant_networks: true,
                    tenant_network_denied_accounts: Some(Vec::new()),
                    ..Default::default()
                })
                .expect("policy"),
            ),
            state: state.clone(),
            max_workloads: 10,
            disk_capacity_bytes: 1 << 40,
            lease_chain: Some(Arc::new(chain)),
        };
        Harness {
            engine,
            admission,
            state,
            _dir: dir,
        }
    }

    /// A gate memory whose fence allows writes now (a verified epoch, read just now).
    fn gate_allowing() -> crate::caller::GateMemory {
        let mut gate = crate::caller::GateMemory::new();
        gate.insert(
            DATABASE_ID.to_string(),
            crate::caller::GateState {
                fence: fence_writer(2),
                restart_attempts: 0,
                next_restart_ms: 0,
            },
        );
        gate
    }

    fn starts(engine: &FakeEngine) -> usize {
        engine
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.as_str() == "start")
            .count()
    }

    /// ADR-058, switch off: a held lease is served from its record (its container, nothing created); a
    /// lease that holds nothing, or whose record is for another lease, is refused and creates nothing.
    #[tokio::test]
    async fn switch_off_serves_only_the_held_lease_from_its_record() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let block = agent_api::proto::DatabaseBlock {
            engine: "postgresql".into(),
            version: 18,
            image: DIGEST.into(),
            members: 1,
            storage_bytes: 1 << 30,
            memory_bytes: 512 << 20,
            nano_cpus: 1_000_000_000,
            pids_limit: 256,
            username: "tenant".into(),
            database: "app".into(),
            server_key: server_identity().2.clone(),
            reuse_lease_id: String::new(),
            group_id: vec![7u8; 32],
        };
        let group = agent_chain::epoch_reader::check_group_id(&block.group_id).expect("group");
        let tenant = TenantAccount::from_committed_lease([7u8; 32]);
        assert!(h
            .state
            .claim_database_group(&tenant.account(), &group, DATABASE_ID)
            .expect("claim"));
        let held = agent_api::specdelivery::VerifiedDatabaseLease {
            lease_id: "7".to_string(),
            workload_id: "switch-off-held".to_string(),
            tenant,
            lease_end_unix: 1_700_000_000,
            lease_active: true,
            resource_hash: [0x33; 32],
        };
        let other = agent_api::specdelivery::VerifiedDatabaseLease {
            lease_id: "8".to_string(),
            ..held.clone()
        };
        // The same layers as the Agent builds: the placement, its prerequisite gate (closed here), the
        // deferred start, then the switch.
        let deferred = Arc::new(crate::epoch_source::DeferredAdmission::new());
        let closed = crate::epoch_source::SwitchOffAdmission {
            inner: deferred.clone(),
        };
        use agent_api::specdelivery::DatabaseAdmission as _;
        assert!(
            !closed.serves_held(&block, &held),
            "nothing is served before the path has started"
        );
        deferred.set(Arc::new(crate::epoch_source::GatedAdmission {
            inner: Arc::new(h.admission),
            gate: Arc::new(crate::epoch_source::PrerequisiteGate::new(vec![
                "the disk quota",
            ])),
        }));
        assert!(
            closed.serves_held(&block, &held),
            "the held lease is served"
        );
        assert!(!closed.serves_held(&block, &other), "another lease is not");
        assert!(!closed.accepting_new());
        // The held lease's own admit needs an epoch source, which this harness does not have; the placement
        // tests cover the served answer with one. Here: the refusal of a new lease, before the inner admission.
        let refused = closed
            .admit(&block, &other, &[])
            .await
            .expect_err("a new database is refused with the switch off");
        assert_eq!(refused, crate::epoch_source::SWITCH_OFF_REFUSAL);
        let created: Vec<String> = h
            .engine
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.starts_with("create"))
            .cloned()
            .collect();
        assert!(created.is_empty(), "{created:?}");
    }

    /// DP50 / A: the start pass starts nothing while the fence's own record holds the database stopped, and
    /// starts it again once the fence has cleared the record.
    #[tokio::test]
    async fn dp50_a_the_start_pass_starts_nothing_the_fence_record_holds() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        h.state
            .mark_gate_stop(DATABASE_ID)
            .expect("the record is written");
        let mut memory = Default::default();
        let pass = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        assert!(pass.started.is_empty());
        assert_eq!(starts(&h.engine), 0);
        assert!(pass
            .refused
            .iter()
            .any(|(id, r)| id == DATABASE_ID && r.contains("write fence")));

        h.state
            .clear_gate_stop(DATABASE_ID)
            .expect("the fence clears it");
        let pass = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        assert_eq!(pass.started, vec![DATABASE_ID.to_string()]);
    }

    /// The tenant record that names the database's container, in `phase`.
    fn store_tenant_record(h: &Harness, phase: WorkloadPhase) {
        let mut record = h.state.workload(DATABASE_ID).expect("record");
        record.workload_id = "6f1d2c3e-0000-4000-8000-000000000001".to_string();
        record.phase = phase;
        h.state
            .reserve_workload(&record, 10)
            .expect("reserve the tenant record");
        h.state.store_workload(&record).expect("tenant record");
    }

    /// ADR-058 Amendment 7: a new database's lease is Created until its first start confirms it, so the
    /// start pass starts it from that state.
    #[tokio::test]
    async fn a_new_database_is_started_while_its_lease_is_still_created() {
        let mut lease = active_lease(10_000);
        lease.state = LeaseState::Created;
        let h = harness(LeaseChain {
            lease: Some(lease),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut record = h.state.workload(DATABASE_ID).expect("record");
        record.phase = WorkloadPhase::Starting;
        h.state.store_workload(&record).expect("store Starting");
        store_tenant_record(&h, WorkloadPhase::Starting);
        let pass = h
            .admission
            .start_pass(&mut Default::default(), &gate_allowing(), Instant::now())
            .await;
        assert_eq!(pass.started, vec![DATABASE_ID.to_string()], "{pass:?}");
        assert_eq!(starts(&h.engine), 1);
    }

    /// ADR-058 Amendment 7: the Agent stopped between the container's start and the saved Running record. The
    /// container runs, the tenant record is still Starting: the start pass runs the start again, which applies
    /// the groups, saves Running and confirms the lease. A database that runs well is left alone, although
    /// its own record says Starting for as long as it runs.
    #[tokio::test]
    async fn a_crash_between_the_container_start_and_its_record_is_finished_by_the_start_pass() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut record = h.state.workload(DATABASE_ID).expect("record");
        record.phase = WorkloadPhase::Starting;
        h.state.store_workload(&record).expect("store Starting");
        h.engine
            .report_running
            .store(true, std::sync::atomic::Ordering::SeqCst);

        store_tenant_record(&h, WorkloadPhase::Running);
        let mut memory = Default::default();
        let pass = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        assert_eq!(
            starts(&h.engine),
            0,
            "a running database is not started again"
        );
        assert!(pass.started.is_empty());

        store_tenant_record(&h, WorkloadPhase::Starting);
        let pass = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        assert_eq!(starts(&h.engine), 1, "the interrupted start is run again");
        assert_eq!(pass.started, vec![DATABASE_ID.to_string()]);
    }

    /// DP50: a start pass whose chain read never answers does not hold the fence up: the fence pass finishes
    /// on time while the start pass is still waiting.
    #[tokio::test]
    async fn dp50_b_a_silent_chain_in_the_start_pass_does_not_delay_the_fence() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: true,
        });
        let mut fence_memory = crate::caller::GateMemory::new();
        let clock = || 0u64;
        let mut start_memory = Default::default();
        let gate = gate_allowing();
        let fence = h.admission.gate_pass(&mut fence_memory, &clock);
        let start = h
            .admission
            .start_pass(&mut start_memory, &gate, Instant::now());
        let (fence, start) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(2), fence),
            tokio::time::timeout(Duration::from_millis(300), start)
        );
        assert!(fence.expect("the fence pass finishes on time").is_ok());
        assert!(
            start.is_err(),
            "the start pass is still waiting on the silent chain"
        );
        assert_eq!(starts(&h.engine), 0);
    }

    /// DP50 / A, restart: the Agent died after the record was written and before the stop. The container is
    /// still running when the Agent comes back. The next fence pass stops it, and the record stays.
    #[tokio::test]
    async fn dp50_c_a_restart_with_record_and_running_container_is_stopped_by_the_fence() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        h.state
            .mark_gate_stop(DATABASE_ID)
            .expect("the record is written before the stop");
        let mut fence_memory = gate_allowing();
        // the fence's last observation is far older than its staleness bound: it may not write any more.
        let later = || 1_000_000u64;
        h.admission
            .gate_pass(&mut fence_memory, &later)
            .await
            .expect("the fence pass runs");
        assert_eq!(
            h.engine
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.as_str() == "stop")
                .count(),
            1,
            "the container is stopped once"
        );
        assert!(
            h.state
                .gate_stopped_ids()
                .expect("the record is read")
                .contains(&DATABASE_ID.to_string()),
            "the record still says the gate stopped it"
        );
    }

    fn writer_read(h: &Harness, epoch: u32, writer: &str, height: u64) {
        h.admission
            .board
            .snapshot_for(DATABASE_ID)
            .record_finalized(epoch, writer.to_string(), height);
    }

    fn up_chain() -> LeaseChain {
        LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        }
    }

    /// The light client has no genesis hash until it is synced: the read is repeated, not given up.
    #[tokio::test]
    async fn dp126_b_the_genesis_hash_is_asked_again_until_the_chain_answers() {
        let mut asked = 0;
        let genesis = crate::epoch_source::genesis_when_ready(
            || {
                asked += 1;
                let ready = asked >= 3;
                async move {
                    if ready {
                        Ok([4u8; 32])
                    } else {
                        Err("not synced")
                    }
                }
            },
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(genesis, [4u8; 32]);
        assert_eq!(asked, 3);
    }

    /// A stop that was recorded but not finished does not hold the database for ever: a finalized read that
    /// names this node clears the record, and the start loop may start the container again.
    #[tokio::test]
    async fn dp50_d_a_recorded_stop_that_never_happened_is_cleared_by_a_fresh_read() {
        let h = harness(up_chain());
        h.state.mark_gate_stop(DATABASE_ID).expect("recorded");
        writer_read(&h, 2, "0xagent-a", 5);
        let mut fence = crate::caller::GateMemory::new();
        h.admission
            .gate_pass(&mut fence, &|| 0u64)
            .await
            .expect("the pass runs");
        assert!(h.state.gate_stopped_ids().expect("read").is_empty());
        let pass = h
            .admission
            .start_pass(&mut Default::default(), &fence, Instant::now())
            .await;
        assert_eq!(pass.started, vec![DATABASE_ID.to_string()], "{pass:?}");
    }

    /// The record of a stop could not be written but the pause was: the database comes back once the fence
    /// allows writes.
    #[tokio::test]
    async fn dp50_e_a_pause_without_its_record_is_started_again_by_the_fence() {
        let h = harness(up_chain());
        let mut record = h.state.workload(DATABASE_ID).expect("record");
        record.phase = WorkloadPhase::Fenced;
        // the harness's end is in the past; the fence restarts only a lease that still runs.
        record.lease_end = None;
        h.state.store_workload(&record).expect("paused");
        writer_read(&h, 2, "0xagent-a", 5);
        let mut fence = crate::caller::GateMemory::new();
        let pass = h
            .admission
            .gate_pass(&mut fence, &|| 0u64)
            .await
            .expect("the pass runs");
        assert_eq!(pass.restarted, vec![DATABASE_ID.to_string()]);
    }

    /// Neither the record nor the pause could be written, and the start loop still holds the fence's copy from
    /// before the refusal: the fence's last answer in memory keeps the database stopped.
    #[tokio::test]
    async fn dp50_f_a_refusal_that_could_not_be_written_still_holds_the_database() {
        let h = harness(up_chain());
        let old_copy = gate_allowing();
        let mut fence = gate_allowing();
        writer_read(&h, 3, "0xagent-b", 5);
        h.admission
            .gate_pass(&mut fence, &|| 0u64)
            .await
            .expect("the pass runs");
        // the state both failed writes would have left.
        h.state.clear_gate_stop(DATABASE_ID).expect("no record");
        let mut record = h.state.workload(DATABASE_ID).expect("record");
        record.phase = WorkloadPhase::Running;
        h.state.store_workload(&record).expect("no pause");
        let pass = h
            .admission
            .start_pass(&mut Default::default(), &old_copy, Instant::now())
            .await;
        assert!(pass.started.is_empty(), "{pass:?}");
        assert_eq!(starts(&h.engine), 0);
    }

    /// a fence that refuses writes starts nothing, even with an Active lease and a down container.
    #[tokio::test]
    async fn dp49_a_refusing_write_fence_starts_nothing() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut memory = Default::default();
        let pass = h
            .admission
            .start_pass(
                &mut memory,
                &crate::caller::GateMemory::new(),
                Instant::now(),
            )
            .await;
        assert!(pass.started.is_empty());
        assert_eq!(starts(&h.engine), 0);
        assert!(pass
            .refused
            .iter()
            .any(|(id, r)| id == DATABASE_ID && r.contains("write fence")));

        // The same database starts once the fence allows writes.
        let pass = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        assert_eq!(pass.started, vec![DATABASE_ID.to_string()]);
        assert_eq!(starts(&h.engine), 1);
    }

    /// a database that starts again forgets its old end, at the start loop itself: a deadline and
    /// chain reading written by an earlier end must not survive the start.
    #[tokio::test]
    async fn dp89_the_start_loop_forgets_the_old_end() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        h.state
            .end_database_retention(DATABASE_ID, Some([1u8; 32]), true, 5_000)
            .expect("an earlier end writes a deadline");
        let before = h.state.volume_retentions().expect("read retention");
        assert_eq!(before[0].1.retained_until, Some(5_000));

        let pass = h
            .admission
            .start_pass(&mut Default::default(), &gate_allowing(), Instant::now())
            .await;
        assert_eq!(pass.started, vec![DATABASE_ID.to_string()]);
        let after = h.state.volume_retentions().expect("read retention");
        assert_eq!(
            after[0].1.retained_until, None,
            "the start loop kept the old deadline"
        );
    }

    /// The start loop starts nothing while the chain cannot be read: the database stays down, and the
    /// engine is never asked to start it.
    #[tokio::test]
    async fn a_database_is_not_started_while_the_chain_cannot_be_read() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: true,
            hang: false,
        });
        let pass = h
            .admission
            .start_pass(&mut Default::default(), &gate_allowing(), Instant::now())
            .await;
        assert!(
            pass.started.is_empty(),
            "started while the chain was unreadable"
        );
        assert_eq!(starts(&h.engine), 0);
        assert!(!pass.refused.is_empty(), "the refusal must say why");
    }

    /// A database whose container stopped is started again by the start loop once the chain can be read.
    /// The start loop keeps nothing in memory that a restart would lose: this pass starts with a fresh
    /// memory, as the Agent's start loop does after its own restart, and the database record is on disk.
    #[tokio::test]
    async fn a_stopped_database_is_started_again_by_a_fresh_start_loop_once_the_chain_reads() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let pass = h
            .admission
            .start_pass(&mut Default::default(), &gate_allowing(), Instant::now())
            .await;
        assert_eq!(pass.started, vec![DATABASE_ID.to_string()]);
        assert_eq!(starts(&h.engine), 1);
    }

    /// a database of another chain is not started, and not written to by the gate, until the
    /// operator confirms the change.
    #[tokio::test]
    async fn dp54_a_database_of_another_chain_is_not_started_until_confirmed() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        h.state
            .bind_chain([1u8; 32])
            .expect("bind the chain this Agent serves");
        h.state
            .settle_workload_chain(
                DATABASE_ID,
                agent_core::local_state::RecordChain::Genesis([9u8; 32]),
            )
            .expect("name the record's chain");

        let pass = h
            .admission
            .start_pass(&mut Default::default(), &gate_allowing(), Instant::now())
            .await;
        assert!(pass.started.is_empty());
        assert_eq!(starts(&h.engine), 0);
        assert!(pass
            .refused
            .iter()
            .any(|(id, r)| id == DATABASE_ID && r.contains("another chain")));
    }

    /// a refused lease waits a minute before the next look; a failed read starts nothing.
    #[tokio::test]
    async fn dp50_a_refused_lease_waits_a_minute_and_a_failed_read_starts_nothing() {
        let h = harness(LeaseChain {
            lease: Some(Lease {
                state: LeaseState::Completed,
                ..active_lease(10_000)
            }),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut memory = Default::default();
        let started = Instant::now();
        let first = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), started)
            .await;
        assert_eq!(first.refused.len(), 1);
        let (_, next_ms, _) = memory[DATABASE_ID];
        assert!(
            next_ms >= 60_000,
            "the refusal waits a minute, got {next_ms} ms"
        );

        // The next pass, straight after, does not look again.
        let second = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), started)
            .await;
        assert!(second.refused.is_empty());
        assert_eq!(starts(&h.engine), 0);

        // A failed read refuses and starts nothing.
        let failing = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: true,
            hang: false,
        });
        let pass = failing
            .admission
            .start_pass(&mut Default::default(), &gate_allowing(), Instant::now())
            .await;
        assert!(pass.started.is_empty());
        assert_eq!(starts(&failing.engine), 0);
    }

    /// a container that starts and dies again counts each start; after START_ATTEMPTS the
    /// database is left alone.
    #[tokio::test]
    async fn dp51_every_start_counts_and_the_loop_stops_after_the_limit() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut memory = Default::default();
        for _ in 0..START_ATTEMPTS {
            let pass = h
                .admission
                .start_pass(&mut memory, &gate_allowing(), Instant::now())
                .await;
            assert_eq!(pass.started.len(), 1);
            // The backoff is not what this test measures: make the next attempt due now.
            for entry in memory.values_mut() {
                entry.1 = 0;
            }
        }
        assert_eq!(starts(&h.engine), START_ATTEMPTS as usize);
        assert_eq!(memory[DATABASE_ID].0, START_ATTEMPTS);

        let pass = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        assert!(pass.started.is_empty());
        assert_eq!(starts(&h.engine), START_ATTEMPTS as usize);
    }

    /// a database whose tenth start worked and which runs is not ended at the limit: its records stay as they are.
    #[tokio::test]
    async fn dp69_a_running_database_at_the_limit_is_not_ended() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut memory = Default::default();
        for _ in 0..START_ATTEMPTS {
            h.admission
                .start_pass(&mut memory, &gate_allowing(), Instant::now())
                .await;
            for entry in memory.values_mut() {
                entry.1 = 0;
            }
        }
        // The tenth start worked: the container runs now.
        h.engine
            .report_running
            .store(true, std::sync::atomic::Ordering::SeqCst);
        h.admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        let record = h.admission.state.workload(DATABASE_ID).expect("record");
        assert_ne!(
            record.phase,
            agent_core::local_state::WorkloadPhase::Failed,
            "the tenth start's record is not Failed while the database runs"
        );
    }

    /// after ten minutes up, the count of attempts starts afresh.
    #[tokio::test]
    async fn dp65_a_long_run_resets_the_count() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        // The database was seen up from the start of the run; the loop's clock is eleven minutes on.
        let mut memory = crate::epoch_source::StartMemory::new();
        memory.insert(DATABASE_ID.to_string(), (3, 0, Some(0)));
        h.engine
            .report_running
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let eleven_minutes_on = Instant::now() - std::time::Duration::from_secs(660);
        h.admission
            .start_pass(&mut memory, &gate_allowing(), eleven_minutes_on)
            .await;
        assert_eq!(
            memory[DATABASE_ID].0, 0,
            "after ten minutes up the count is back at zero"
        );
    }

    /// a paused database that had reached the start limit is not ended by the start loop: a pause is the
    /// gate's, so its record stays Fenced.
    #[tokio::test]
    async fn dp73_a_pause_at_the_limit_is_not_ended_by_the_start_loop() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut memory = Default::default();
        for _ in 0..START_ATTEMPTS {
            h.admission
                .start_pass(&mut memory, &gate_allowing(), Instant::now())
                .await;
            for entry in memory.values_mut() {
                entry.1 = 0;
            }
        }
        // The tenant's record of the same container, Running.
        let mut tenant = h.admission.state.workload(DATABASE_ID).expect("record");
        tenant.workload_id = "tenant-on-the-database-container".to_string();
        tenant.phase = agent_core::local_state::WorkloadPhase::Running;
        h.admission
            .state
            .reserve_workload(&tenant, 10)
            .expect("reserve");
        h.admission.state.store_workload(&tenant).expect("store");
        // The gate pauses it: the record is Fenced and its container is down.
        let mut record = h.admission.state.workload(DATABASE_ID).expect("record");
        record.phase = agent_core::local_state::WorkloadPhase::Fenced;
        h.admission.state.store_workload(&record).expect("store");
        h.admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        let record = h.admission.state.workload(DATABASE_ID).expect("record");
        assert_eq!(
            record.phase,
            agent_core::local_state::WorkloadPhase::Fenced,
            "the start loop ended a paused database"
        );
        assert_eq!(
            h.admission
                .state
                .workload("tenant-on-the-database-container")
                .expect("tenant record")
                .phase,
            agent_core::local_state::WorkloadPhase::Running,
            "the start loop ended the tenant's record of a paused database"
        );
    }

    /// once the last start attempt has failed, the database is Failed, not left Starting or Running.
    #[tokio::test]
    async fn dp64_after_the_last_attempt_the_database_is_failed() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut memory = Default::default();
        for _ in 0..START_ATTEMPTS {
            let pass = h
                .admission
                .start_pass(&mut memory, &gate_allowing(), Instant::now())
                .await;
            assert_eq!(pass.started.len(), 1);
            for entry in memory.values_mut() {
                entry.1 = 0;
            }
        }
        // The next pass finds the limit reached: the database is Failed, so the heartbeat does not report it running.
        let _ = h
            .admission
            .start_pass(&mut memory, &gate_allowing(), Instant::now())
            .await;
        let record = h.admission.state.workload(DATABASE_ID).expect("record");
        assert_eq!(record.phase, agent_core::local_state::WorkloadPhase::Failed);
    }

    /// the record is read after the operation lock is taken. A tenant's stop that lands while
    /// the loop waits for the lock wins.
    #[tokio::test]
    async fn dp37_a_stop_that_lands_while_the_loop_waits_for_the_lock_wins() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let guard = h.admission.operations.clone().lock_owned().await;
        let mut stopped = h.state.workload(DATABASE_ID).expect("record");
        let state = h.state.clone();
        let stop = async move {
            stopped.phase = WorkloadPhase::Stopped;
            state.store_workload(&stopped).expect("stop");
            drop(guard);
        };
        let mut memory = Default::default();
        let gate = gate_allowing();
        let (pass, ()) = tokio::join!(
            h.admission.start_pass(&mut memory, &gate, Instant::now()),
            stop
        );
        assert!(pass.started.is_empty());
        assert_eq!(starts(&h.engine), 0);
    }

    /// ADR-058: a tenant's stop retains the database before its container goes. If the Agent stops in
    /// between, the start loop finds a Retained record with an Active lease and a down container, and it
    /// must not start the database.
    #[tokio::test]
    async fn a_retained_database_is_not_started_after_a_crash_in_the_stop() {
        let h = harness(LeaseChain {
            lease: Some(active_lease(10_000)),
            head: 100,
            fail: false,
            hang: false,
        });
        let mut retained = h.state.workload(DATABASE_ID).expect("record");
        retained.phase = WorkloadPhase::Retained;
        h.state.store_workload(&retained).expect("retain");
        let pass = h
            .admission
            .start_pass(&mut Default::default(), &gate_allowing(), Instant::now())
            .await;
        assert!(pass.started.is_empty());
        assert_eq!(starts(&h.engine), 0);
    }

    /// a created database has its access file in the mount before the container starts.
    #[tokio::test]
    async fn dp52_create_writes_the_access_file_to_the_mount() {
        let engine = FakeEngine::default();
        let st = store("hba");
        let s = spec();
        create_database(&engine, &st, &s, "pw", &good_placement(), &tenant_files())
            .await
            .unwrap();
        let dir = engine.created.lock().unwrap()[0]
            .secrets_dir
            .clone()
            .unwrap();
        assert!(dir.join(crate::rules::HBA_FILE_NAME).is_file());
    }
}

#[tokio::test]
async fn the_start_rewrites_the_backup_subnet_when_docker_gives_another_and_refuses_a_bad_one() {
    let engine = FakeEngine::default();
    let st = store("prepare-start");
    let key = crate::database_secret_key(Uuid::new_v4());
    let dir = st.dir_for(&key);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(crate::rules::HBA_FILE_NAME),
        hba_conf("tenantdb", "tenant_app", "10.210.0.0/16").unwrap(),
    )
    .unwrap();
    // The tenant's network was made again with another subnet: the start names that one.
    *engine.subnet.lock().unwrap() = Some("10.240.0.0/16".to_string());
    let proof = crate::prepare_start(&engine, &st, &key, "container-1")
        .await
        .expect("the start is checked");
    let file = std::fs::read_to_string(dir.join(crate::rules::HBA_FILE_NAME)).unwrap();
    assert!(file.contains("\"openinfra_backup\" 10.240.0.0/16 cert"));
    assert!(!file.contains("10.210.0.0/16"));
    crate::start_checked(
        &engine,
        proof,
        agent_core::gate::StartMounts::Volumes(&["volume-1"]),
    )
    .await
    .expect("started");
    assert!(engine.calls.lock().unwrap().contains(&"start".to_string()));
    // A subnet that is not one IPv4 network refuses the start, and the file stays as it was.
    *engine.subnet.lock().unwrap() = Some("samenet".to_string());
    assert!(crate::prepare_start(&engine, &st, &key, "container-1")
        .await
        .is_err());
    assert_eq!(
        std::fs::read_to_string(dir.join(crate::rules::HBA_FILE_NAME)).unwrap(),
        file
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn provision_runs_the_setup_with_no_network_then_serves_on_the_tenant_network() {
    // Design revision 2: the setup run has no network and mounts the init folder; the serving container is
    // created afterwards on the tenant network, with no init folder.
    let engine = FakeEngine::default();
    let st = store("prov-init");
    let s = spec();
    provision_with_material(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
    )
    .await
    .unwrap();
    let created = engine.created.lock().unwrap();
    assert_eq!(
        created.len(),
        3,
        "one setup run, the marker helper, then the serving container"
    );
    assert!(
        created[0].isolated && created[0].network.is_none(),
        "the setup run has no network"
    );
    assert!(
        created[0].init_dir.is_some(),
        "the setup run mounts the init folder"
    );
    assert!(
        created[1].isolated && created[1].name.contains("pgmarker"),
        "the marker helper is isolated"
    );
    assert!(
        created[2].init_dir.is_none(),
        "the serving container never mounts the init folder"
    );
    assert!(!created[2].isolated);
    assert!(created[2].network.is_some());
    let sql = engine
        .setup_sql
        .lock()
        .unwrap()
        .clone()
        .expect("the setup run saw the init file");
    assert!(sql.contains("CREATE ROLE"), "{sql}");
    assert!(sql.contains(TENANT_VERIFIER), "{sql}");
    assert!(
        !sql.contains("pw-secret-value"),
        "the password never reaches the init file"
    );
    assert!(
        sql.contains("ALTER ROLE"),
        "the admin is locked last: {sql}"
    );
    let init_dir = created[0].init_dir.clone().unwrap();
    assert!(
        !init_dir.join(INIT_FILE_NAME).exists(),
        "the init file is erased after the setup"
    );
}

#[tokio::test]
async fn a_setup_run_that_does_not_exit_zero_serves_nothing() {
    let engine = FakeEngine::default();
    engine
        .setup_exit
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let st = store("prov-setup-fails");
    let s = spec();
    let result = provision_with_material(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
    )
    .await;
    assert!(result.is_err(), "a setup that exits 1 refuses the database");
    let created = engine.created.lock().unwrap();
    assert_eq!(
        created.len(),
        1,
        "no serving container is created after a failed setup"
    );
    assert!(created[0].isolated);
}

#[tokio::test]
async fn stop_erases_the_database_files_after_a_provision() {
    let engine = FakeEngine::default();
    let st = store("prov-init-stop");
    let s = spec();
    let inst = provision_with_material(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
    )
    .await
    .unwrap();
    let secrets_dir = st.dir_for(&database_secret_key(s.workload_id));
    assert!(secrets_dir.exists());
    stop(&engine, &st, &inst).await.unwrap();
    assert!(
        !secrets_dir.exists(),
        "the database's secret folder does not outlive the container"
    );
}

/// Step 2 of the first-start design (revision 2), against a real server: the one-shot setup run on the pinned
/// image, with no network, exits 0; a second setup on the same volume exits 1; the serving container, created
/// after the setup and without the init folder, accepts the tenant's password, refuses the admin, and keeps the
/// data across a restart. Needs a running Docker daemon with the pinned image present:
/// `cargo test -p agent-pgdb real_init_script -- --ignored`.
#[test]
#[ignore = "needs dockerd and the pinned PostgreSQL 18 image"]
fn real_init_script_on_the_pinned_image() {
    use std::process::Command;
    const IMAGE: &str =
        "postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579";
    fn docker(args: &[&str]) -> (bool, String) {
        let out = Command::new("docker")
            .args(args)
            .output()
            .expect("docker runs");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text.trim().to_string())
    }
    fn exit_status(name: &str) -> String {
        docker(&["inspect", "-f", "{{.State.ExitCode}}", name]).1
    }
    struct Cleanup(Vec<String>, Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for c in &self.0 {
                let _ = Command::new("docker").args(["rm", "-f", c]).output();
            }
            for v in &self.1 {
                let _ = Command::new("docker")
                    .args(["volume", "rm", "-f", v])
                    .output();
            }
        }
    }
    let tag = Uuid::new_v4().simple().to_string();
    let serve = format!("oi-real-{tag}");
    let setup = format!("oi-setup-{tag}");
    let setup_again = format!("oi-setup2-{tag}");
    let probe = format!("oi-probe-{tag}");
    let volume = format!("oi-real-data-{tag}");
    let _cleanup = Cleanup(
        vec![
            serve.clone(),
            setup.clone(),
            setup_again.clone(),
            probe.clone(),
        ],
        vec![volume.clone()],
    );

    // 1. A verifier for a known password, made by the same server image: the tenant's password is "tenant-probe-pw".
    let (ok, _) = docker(&[
        "run",
        "-d",
        "--name",
        &probe,
        "-e",
        "POSTGRES_PASSWORD=tenant-probe-pw",
        IMAGE,
    ]);
    assert!(ok, "the probe server starts");
    let mut verifier = String::new();
    for _ in 0..60 {
        let (ok, text) = docker(&[
            "exec",
            &probe,
            "psql",
            "-U",
            "postgres",
            "-tAc",
            "SELECT rolpassword FROM pg_authid WHERE rolname = 'postgres'",
        ]);
        if ok && text.starts_with("SCRAM-SHA-256$") {
            verifier = text;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    assert!(
        verifier.starts_with("SCRAM-SHA-256$"),
        "a verifier is read back"
    );
    let _ = docker(&["rm", "-f", &probe]);

    // 2. The init folder and the password file, as `provision` writes them, through the same store.
    let st = store("real-init");
    let sql = rules::init_sql("tenantdb", "tenant_app", &verifier).expect("init sql");
    let init_dir = st
        .materialize_with(
            &database_init_secret_key(Uuid::new_v4()),
            &[SecretFile {
                name: rules::INIT_FILE_NAME.to_string(),
                value: sql.into_bytes(),
            }],
            &[],
        )
        .expect("init folder");
    let secrets_dir = st
        .materialize_with(
            &database_secret_key(Uuid::new_v4()),
            &[SecretFile {
                name: PASSWORD_SECRET_NAME.to_string(),
                value: b"admin-unused-pw".to_vec(),
            }],
            &[],
        )
        .expect("secret folder");
    let init_mount = format!(
        "{}:{}:ro",
        init_dir.display(),
        agent_executor::INIT_SCRIPTS_MOUNT_PATH
    );
    let secret_mount = format!("{}:{SECRETS_MOUNT_PATH}:ro", secrets_dir.display());
    let vol_mount = format!("{volume}:{DATA_DIR}");
    let common = |name: &str| -> Vec<String> {
        vec![
            "run".into(),
            "-d".into(),
            "--name".into(),
            name.into(),
            "-e".into(),
            format!("POSTGRES_USER={ADMIN_USER}"),
            "-e".into(),
            format!("{PASSWORD_FILE_ENV}={SECRETS_MOUNT_PATH}/{PASSWORD_SECRET_NAME}"),
            "-e".into(),
            "POSTGRES_DB=postgres".into(),
            "-e".into(),
            format!("PGDATA={PGDATA}"),
            "-v".into(),
            vol_mount.clone(),
            "-v".into(),
            secret_mount.clone(),
        ]
    };

    // 3. Setup: one-shot, no network, the image's own setup script, exit 0 only once the init finished.
    let mut args = common(&setup);
    args.extend([
        "--network".into(),
        "none".into(),
        "--restart".into(),
        "no".into(),
        "-v".into(),
        init_mount.clone(),
        IMAGE.into(),
        "docker-enforce-initdb.sh".into(),
        "postgres".into(),
    ]);
    args.remove(1); // no -d: the run is waited for
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ran, text) = docker(&args);
    assert_eq!(
        exit_status(&setup),
        "0",
        "the setup run exits 0: {text} {ran}"
    );

    // 4. A second setup on the same volume is refused: the database already exists (exit 1).
    let mut again = common(&setup_again);
    again.retain(|a| a != "-d");
    again.extend([
        "--network".into(),
        "none".into(),
        "--restart".into(),
        "no".into(),
        IMAGE.into(),
        "docker-enforce-initdb.sh".into(),
        "postgres".into(),
    ]);
    let again: Vec<&str> = again.iter().map(String::as_str).collect();
    let _ = docker(&again);
    assert_eq!(
        exit_status(&setup_again),
        "1",
        "a second setup on the volume is refused"
    );

    // 5. Serving: created after the setup, with no init folder, on the default bridge for this test.
    let mut serving = common(&serve);
    serving.push(IMAGE.into());
    let serving: Vec<&str> = serving.iter().map(String::as_str).collect();
    let (ok, text) = docker(&serving);
    assert!(ok, "the database serves: {text}");
    let mut ready = false;
    for _ in 0..90 {
        let (ok, _) = docker(&[
            "exec",
            &serve,
            "pg_isready",
            "-h",
            "127.0.0.1",
            "-p",
            "5432",
        ]);
        if ok {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    assert!(ready, "the server listens on TCP");

    // Step 2 (TLS login, the admin lock, the access file through `hba_file`) needs a server certificate and the
    // access file; this run covers the setup and the restart on the same volume only.
    let (ok, text) = docker(&["restart", &serve]);
    assert!(ok, "the container restarts: {text}");
    let mut back = false;
    for _ in 0..90 {
        if docker(&[
            "exec",
            &serve,
            "pg_isready",
            "-h",
            "127.0.0.1",
            "-p",
            "5432",
        ])
        .0
        {
            back = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    assert!(
        back,
        "the server answers again after the restart, on the same data"
    );
}

/// The setup run through the Rust code on a real daemon: a run that exits 3 is refused; a run over a short
/// time limit is refused and stopped; a clean run is accepted; each run's container is gone afterwards.
/// `cargo test -p agent-pgdb run_setup_on_a_real_daemon -- --ignored` (needs dockerd and the pinned image).
const PINNED: &str =
    "postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579";

#[tokio::test]
#[ignore = "needs dockerd and the pinned image"]
async fn run_setup_on_a_real_daemon_keeps_the_status_and_the_time_limit() {
    use std::process::Command;
    let engine = agent_executor::BollardEngine::connect().expect("docker");
    engine.prepare_image(PINNED).await.expect("image");
    let tag = Uuid::new_v4().simple().to_string();
    let volume = format!("oi-run-setup-{tag}");
    engine.ensure_volume(&volume, None).await.expect("volume");
    let run = |name: &str, cmd: &[&str]| ContainerSpec {
        network_alias: None,
        network: None,
        isolated: true,
        user: None,
        name: format!("{name}-{tag}"),
        image: PINNED.into(),
        labels: HashMap::new(),
        memory_bytes: 64 << 20,
        nano_cpus: 500_000_000,
        pids_limit: 64,
        egress_mbps: 0,
        volume_mounts: Vec::new(),
        disk_quota: None,
        security_group_rules: None,
        secrets_dir: None,
        init_dir: None,
        gpu_device_ids: Vec::new(),
        env: Vec::new(),
        cmd: cmd.iter().map(|c| c.to_string()).collect(),
    };
    let minute = std::time::Duration::from_secs(60);
    // the run goes through the real wrapper, which has no hook: a run with no network is the only start it allows.
    let guarded = crate::started::GuardedEngine::new(std::sync::Arc::new(engine), None);
    let engine = &guarded;

    let failed = run("oi-setup-fail", &["sh", "-c", "exit 3"]);
    let refused = run_setup(engine, &failed, &volume, minute).await;
    assert!(refused.is_err(), "a run that exits 3 is refused");

    let slow = run("oi-setup-slow", &["sleep", "60"]);
    let started = std::time::Instant::now();
    let over = run_setup(engine, &slow, &volume, std::time::Duration::from_secs(3)).await;
    assert!(over.is_err(), "a run over its limit is refused");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "the limit is applied"
    );

    let clean = run("oi-setup-ok", &["true"]);
    assert!(
        run_setup(engine, &clean, &volume, minute).await.is_ok(),
        "a clean run is accepted"
    );

    let left = Command::new("docker")
        .args(["ps", "-a", "-q", "--filter", &format!("name={tag}")])
        .output()
        .expect("docker runs");
    let left_text = String::from_utf8_lossy(&left.stdout).to_string();
    let _ = Command::new("docker")
        .args(["volume", "rm", "-f", &volume])
        .output();
    assert!(
        left_text.trim().is_empty(),
        "no setup container is left: {left_text}"
    );
}

#[tokio::test]
async fn a_recheck_that_refuses_after_the_setup_serves_nothing_and_the_lock_comes_back() {
    // the stepped provision returns with the operation lock held again, and a recheck that refuses
    // (the database was ended while its setup ran) creates no serving container.
    let engine = FakeEngine::default();
    let st = store("stepped-refuses");
    let s = spec();
    let lock = tokio::sync::Mutex::new(());
    let mut guard = Some(lock.lock().await);
    let refuse = || Err(PgError::Refused("ended meanwhile".into()));
    let result = provision_with_material_stepped(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
        Some(&lock),
        &mut guard,
        &refuse,
        &crate::NoMarks,
    )
    .await;
    assert!(result.is_err(), "a refusing recheck refuses the database");
    assert!(guard.is_some(), "the lock is taken back before the recheck");
    let created = engine.created.lock().unwrap();
    assert_eq!(
        created.len(),
        1,
        "only the setup run was created; no serving container"
    );
    assert!(created[0].isolated);
}

#[tokio::test]
async fn the_setup_run_is_outside_the_lock() {
    // while the setup run is waiting, the operation lock is free for other work.
    let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    let engine = FakeEngine {
        probe_lock: Some(lock.clone()),
        ..Default::default()
    };
    let st = store("stepped-free");
    let s = spec();
    let mut guard = Some(lock.lock().await);
    let result = provision_with_material_stepped(
        &engine,
        &st,
        &s,
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
        Some(&*lock),
        &mut guard,
        &|| Ok(()),
        &crate::NoMarks,
    )
    .await;
    assert!(result.is_ok(), "{result:?}");
    assert!(
        engine
            .lock_free_during_setup
            .load(std::sync::atomic::Ordering::SeqCst),
        "the lock is free during the setup run"
    );
    assert!(guard.is_some(), "the lock is held again at the end");
}

/// Records the setup record's calls in order, as the placement makes them.
#[derive(Default)]
struct OrderMarks(Mutex<Vec<String>>);

impl crate::SetupMarks for OrderMarks {
    fn begin(&self) -> Result<(), PgError> {
        self.0.lock().unwrap().push("begin".into());
        Ok(())
    }
    fn expected_marker(&self) -> Vec<u8> {
        vec![5u8; 64]
    }
    fn complete(&self) -> Result<(), PgError> {
        self.0.lock().unwrap().push("complete".into());
        Ok(())
    }
}

#[tokio::test]
async fn the_record_begins_before_the_setup_and_completes_only_after_the_marker() {
    // begin, then the setup run, then the marker, then complete, then the serving container.
    let engine = FakeEngine::default();
    let st = store("marks-ok");
    let marks = OrderMarks::default();
    let mut no_lock = None;
    provision_with_material_stepped(
        &engine,
        &st,
        &spec(),
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
        None,
        &mut no_lock,
        &|| Ok(()),
        &marks,
    )
    .await
    .expect("the database is made");
    assert_eq!(
        *marks.0.lock().unwrap(),
        vec!["begin".to_string(), "complete".to_string()]
    );
    let calls = engine.calls.lock().unwrap().clone();
    let marker_at = calls
        .iter()
        .position(|c| c == "create_marker")
        .expect("the marker helper ran");
    let serve_at = calls
        .iter()
        .rposition(|c| c == "create")
        .expect("the serving container");
    assert!(
        marker_at < serve_at,
        "the marker is written before the serving container"
    );
}

#[tokio::test]
async fn a_marker_that_is_not_written_completes_nothing_and_serves_nothing() {
    // A crash or a refusal between the setup and the marker: the record stays "started", nothing is served.
    let engine = FakeEngine::default();
    engine
        .marker_exit
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let st = store("marks-fail");
    let marks = OrderMarks::default();
    let mut no_lock = None;
    let result = provision_with_material_stepped(
        &engine,
        &st,
        &spec(),
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
        None,
        &mut no_lock,
        &|| Ok(()),
        &marks,
    )
    .await;
    assert!(result.is_err(), "no marker, no database");
    assert_eq!(
        *marks.0.lock().unwrap(),
        vec!["begin".to_string()],
        "the record is never completed"
    );
    assert_eq!(
        engine.created.lock().unwrap().len(),
        2,
        "the setup run and the marker helper only"
    );
}

#[tokio::test]
async fn a_setup_that_fails_leaves_the_record_started_and_no_marker() {
    let engine = FakeEngine::default();
    engine
        .setup_exit
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let st = store("marks-setup-fail");
    let marks = OrderMarks::default();
    let mut no_lock = None;
    let result = provision_with_material_stepped(
        &engine,
        &st,
        &spec(),
        "pw-secret-value",
        &good_placement(),
        &tenant_files(),
        None,
        &mut no_lock,
        &|| Ok(()),
        &marks,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(*marks.0.lock().unwrap(), vec!["begin".to_string()]);
    assert!(
        !engine
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "create_marker"),
        "no marker helper after a failed setup"
    );
}

/// Step 5 (first-start design): the serving container of the pinned image, started with the Agent's own server
/// command and access file, accepts the tenant over TLS with its password, refuses a wrong password, refuses a
/// plain connection, and refuses the admin. Needs dockerd, the pinned image and openssl.
/// `cargo test -p agent-pgdb serving_login_over_tls -- --ignored`.
#[test]
#[ignore = "needs dockerd, the pinned image and openssl"]
fn serving_login_over_tls_through_the_access_file() {
    use std::process::Command;
    const IMAGE: &str =
        "postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579";
    fn docker(args: &[&str]) -> (bool, String) {
        let out = Command::new("docker")
            .args(args)
            .output()
            .expect("docker runs");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .trim()
            .to_string(),
        )
    }
    struct Cleanup(Vec<String>, Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for c in &self.0 {
                let _ = Command::new("docker").args(["rm", "-f", c]).output();
            }
            for v in &self.1 {
                let _ = Command::new("docker")
                    .args(["volume", "rm", "-f", v])
                    .output();
            }
        }
    }
    let tag = Uuid::new_v4().simple().to_string();
    let serve = format!("oi-tls-{tag}");
    let setup = format!("oi-tls-setup-{tag}");
    let probe = format!("oi-tls-probe-{tag}");
    let volume = format!("oi-tls-data-{tag}");
    let _cleanup = Cleanup(
        vec![serve.clone(), setup.clone(), probe.clone()],
        vec![volume.clone()],
    );

    // 1. A verifier for the tenant's password, made by the same image.
    let (ok, _) = docker(&[
        "run",
        "-d",
        "--name",
        &probe,
        "-e",
        "POSTGRES_PASSWORD=tenant-probe-pw",
        IMAGE,
    ]);
    assert!(ok, "the probe starts");
    let mut verifier = String::new();
    for _ in 0..60 {
        let (ok, text) = docker(&[
            "exec",
            &probe,
            "psql",
            "-U",
            "postgres",
            "-tAc",
            "SELECT rolpassword FROM pg_authid WHERE rolname = 'postgres'",
        ]);
        if ok && text.starts_with("SCRAM-SHA-256$") {
            verifier = text;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    assert!(verifier.starts_with("SCRAM-SHA-256$"));
    let _ = docker(&["rm", "-f", &probe]);

    // 2. The server certificate (self-signed, for the test), the admin's password, the access file.
    let pki = std::env::temp_dir().join(format!("oi-tls-{tag}"));
    std::fs::create_dir_all(&pki).unwrap();
    let openssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(&pki)
            .output()
            .expect("openssl runs");
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-keyout",
        "key.pem",
        "-out",
        "cert.pem",
        "-days",
        "1",
        "-subj",
        "/CN=tenant",
    ]);
    let cert = std::fs::read(pki.join("cert.pem")).unwrap();
    let key = std::fs::read(pki.join("key.pem")).unwrap();
    let (_, bridge) = docker(&[
        "network",
        "inspect",
        "bridge",
        "-f",
        "{{(index .IPAM.Config 0).Subnet}}",
    ]);
    let st = store("tls-login");
    let sql = rules::init_sql("tenantdb", "tenant_app", &verifier).expect("init sql");
    let init_dir = st
        .materialize_with(
            &database_init_secret_key(Uuid::new_v4()),
            &[SecretFile {
                name: rules::INIT_FILE_NAME.to_string(),
                value: sql.into_bytes(),
            }],
            &[],
        )
        .expect("init folder");
    let uid = 999; // the image's postgres user
    let secrets_dir = st
        .materialize_with(
            &database_secret_key(Uuid::new_v4()),
            &[
                SecretFile {
                    name: PASSWORD_SECRET_NAME.to_string(),
                    value: b"admin-unused-pw".to_vec(),
                },
                SecretFile {
                    name: SERVER_CERT_NAME.to_string(),
                    value: cert.clone(),
                },
                SecretFile {
                    name: SERVER_KEY_NAME.to_string(),
                    value: key,
                },
                SecretFile {
                    name: rules::DATABASE_CA_NAME.to_string(),
                    value: cert,
                },
                SecretFile {
                    name: HBA_FILE_NAME.to_string(),
                    value: rules::hba_conf("tenantdb", "tenant_app", bridge.trim())
                        .expect("hba")
                        .into_bytes(),
                },
            ],
            &[(
                SERVER_KEY_NAME,
                agent_executor::secret_store::FileMode {
                    mode: 0o400,
                    owner: Some(uid),
                },
            )],
        )
        .expect("secret folder");
    let vol_mount = format!("{volume}:{DATA_DIR}");
    let secret_mount = format!("{}:{SECRETS_MOUNT_PATH}:ro", secrets_dir.display());
    let base_env = vec![
        "-e".to_string(),
        format!("POSTGRES_USER={ADMIN_USER}"),
        "-e".to_string(),
        format!("{PASSWORD_FILE_ENV}={SECRETS_MOUNT_PATH}/{PASSWORD_SECRET_NAME}"),
        "-e".to_string(),
        "POSTGRES_DB=postgres".to_string(),
        "-e".to_string(),
        format!("PGDATA={PGDATA}"),
    ];

    // 3. The one-shot setup, then the serving container with the Agent's own server command.
    let mut run = vec![
        "run".to_string(),
        "--name".into(),
        setup.clone(),
        "--network".into(),
        "none".into(),
        "-v".into(),
        vol_mount.clone(),
        "-v".into(),
        secret_mount.clone(),
        "-v".into(),
        format!(
            "{}:{}:ro",
            init_dir.display(),
            agent_executor::INIT_SCRIPTS_MOUNT_PATH
        ),
    ];
    run.extend(base_env.clone());
    run.extend([
        IMAGE.into(),
        "docker-enforce-initdb.sh".into(),
        "postgres".into(),
    ]);
    let run: Vec<&str> = run.iter().map(String::as_str).collect();
    let _ = docker(&run);
    assert_eq!(
        docker(&["inspect", "-f", "{{.State.ExitCode}}", &setup]).1,
        "0",
        "the setup exits 0"
    );

    let mut serving = vec![
        "run".to_string(),
        "-d".into(),
        "--name".into(),
        serve.clone(),
        "-v".into(),
        vol_mount.clone(),
        "-v".into(),
        secret_mount.clone(),
    ];
    serving.extend(base_env);
    serving.push(IMAGE.into());
    serving.extend(server_command());
    let serving: Vec<&str> = serving.iter().map(String::as_str).collect();
    let (ok, text) = docker(&serving);
    assert!(ok, "the database serves: {text}");
    let mut ready = false;
    for _ in 0..90 {
        if docker(&[
            "exec",
            &serve,
            "pg_isready",
            "-h",
            "127.0.0.1",
            "-p",
            "5432",
        ])
        .0
        {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    assert!(ready, "the server answers");
    let (_, ip) = docker(&[
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        &serve,
    ]);
    let host = format!("host={} port=5432 dbname=tenantdb", ip.trim());
    let login = |user: &str, password: &str, sslmode: &str| {
        docker(&[
            "exec",
            "-e",
            &format!("PGPASSWORD={password}"),
            &serve,
            "psql",
            &format!("{host} user={user} sslmode={sslmode}"),
            "-tAc",
            "SELECT 1",
        ])
    };
    // 4. The tenant over TLS with its password.
    let (ok, text) = login("tenant_app", "tenant-probe-pw", "require");
    assert!(ok && text == "1", "the tenant logs in over TLS: {text}");
    // 5. A wrong password, a plain connection, and the admin are all refused.
    assert!(
        !login("tenant_app", "not-the-password", "require").0,
        "a wrong password is refused"
    );
    assert!(
        !login("tenant_app", "tenant-probe-pw", "disable").0,
        "a plain connection is refused"
    );
    assert!(
        !login(ADMIN_USER, "admin-unused-pw", "require").0,
        "the admin cannot log in"
    );
    let _ = std::fs::remove_dir_all(&pki);
}

/// Every stop, before and after each engine call, then a second stop during the recovery.
#[cfg(test)]
/// A fake Docker that refuses a name in use and a volume in use, and stops for good before or after any one of its
/// calls, as a killed Agent does.
mod stop_matrix_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    #[derive(Clone)]
    struct Made {
        id: String,
        name: String,
        workload: Option<String>,
        running: bool,
    }
    #[derive(Default)]
    struct Sim {
        n: AtomicUsize,
        stop_at: AtomicUsize,
        after: AtomicBool,
        ids: AtomicUsize,
        cs: Mutex<Vec<Made>>,
        vols: Mutex<Vec<(String, bool)>>,
        log: Mutex<Vec<String>>,
        hit: tokio::sync::Notify,
    }
    impl Sim {
        fn arm(&self, at: usize, after: bool) {
            self.n.store(0, Ordering::SeqCst);
            self.stop_at.store(at, Ordering::SeqCst);
            self.after.store(after, Ordering::SeqCst);
        }
        fn last(&self) -> String {
            self.log.lock().unwrap().last().cloned().unwrap_or_default()
        }
        async fn point(&self, what: &str, after: bool) {
            if after != self.after.load(Ordering::SeqCst) {
                return;
            }
            let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
            self.log.lock().unwrap().push(what.to_string());
            if n == self.stop_at.load(Ordering::SeqCst) {
                self.hit.notify_one();
                std::future::pending::<()>().await;
            }
        }
    }
    fn err(s: &str) -> ExecutorError {
        ExecutorError::Engine(s.into())
    }
    #[async_trait]
    impl ContainerEngine for Sim {
        async fn create(&self, spec: &ContainerSpec) -> Result<String, ExecutorError> {
            let w = format!(
                "create {}",
                &spec.name[..spec.name.len().saturating_sub(37)]
            );
            self.point(&w, false).await;
            let r = {
                let mut cs = self.cs.lock().unwrap();
                if cs.iter().any(|c| c.name == spec.name) {
                    Err(err("409 the container name is already in use"))
                } else {
                    let id = format!("{}#{}", spec.name, self.ids.fetch_add(1, Ordering::SeqCst));
                    let workload = if spec.labels.get("openinfra.kind").map(String::as_str)
                        == Some("managed-postgres")
                    {
                        spec.labels.get("openinfra.workload").cloned()
                    } else {
                        None
                    };
                    cs.push(Made {
                        id: id.clone(),
                        name: spec.name.clone(),
                        workload,
                        running: false,
                    });
                    Ok(id)
                }
            };
            self.point(&w, true).await;
            r
        }
        async fn start(
            &self,
            id: &str,
            _m: agent_core::gate::StartMounts<'_>,
        ) -> Result<(), ExecutorError> {
            self.point("start", false).await;
            {
                let mut cs = self.cs.lock().unwrap();
                cs.iter_mut()
                    .find(|c| c.id == id)
                    .ok_or(err("gone"))?
                    .running = true;
            }
            if id.starts_with("openinfra-pgmarker-") && !id.contains("check") {
                for v in self.vols.lock().unwrap().iter_mut() {
                    v.1 = true;
                }
            }
            self.point("start", true).await;
            Ok(())
        }
        async fn wait_exit(
            &self,
            id: &str,
            _t: std::time::Duration,
        ) -> Result<Option<i64>, ExecutorError> {
            self.point("wait", false).await;
            {
                let mut cs = self.cs.lock().unwrap();
                if let Some(c) = cs.iter_mut().find(|c| c.id == id) {
                    c.running = false;
                }
            }
            let marked = self.vols.lock().unwrap().iter().any(|v| v.1);
            self.point("wait", true).await;
            Ok(Some(if id.contains("pgmarker-check") && !marked {
                3
            } else {
                0
            }))
        }
        async fn stop(&self, id: &str) -> Result<(), ExecutorError> {
            if let Some(c) = self.cs.lock().unwrap().iter_mut().find(|c| c.id == id) {
                c.running = false;
            }
            Ok(())
        }
        async fn inspect(&self, id: &str) -> Result<ContainerObservation, ExecutorError> {
            match self.cs.lock().unwrap().iter().find(|c| c.id == id) {
                Some(c) => Ok(ContainerObservation {
                    running: c.running,
                    status: "x".into(),
                }),
                None => Err(ExecutorError::NotFound(id.into())),
            }
        }
        async fn remove(&self, id: &str) -> Result<(), ExecutorError> {
            self.point("remove", false).await;
            self.cs.lock().unwrap().retain(|c| c.id != id);
            self.point("remove", true).await;
            Ok(())
        }
        async fn remove_keeping_volumes(&self, id: &str) -> Result<(), ExecutorError> {
            self.remove(id).await
        }
        async fn remove_image_reference(&self, _r: &str) -> Result<(), ExecutorError> {
            Ok(())
        }
        async fn image_references(&self) -> Result<Vec<String>, ExecutorError> {
            Ok(vec![])
        }
        async fn image_user_uid(&self, _i: &str, _u: &str) -> Result<Option<u32>, ExecutorError> {
            self.point("uid", false).await;
            Ok(Some(fake_server_uid()))
        }
        async fn image_user_gid(&self, _i: &str, _u: &str) -> Result<Option<u32>, ExecutorError> {
            Ok(Some(999))
        }
        async fn never_started(&self, id: &str) -> Result<bool, ExecutorError> {
            Ok(!self
                .cs
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.id == id && c.running))
        }
        async fn database_setup_containers(
            &self,
        ) -> Result<Vec<agent_executor::SetupContainer>, ExecutorError> {
            Ok(self
                .cs
                .lock()
                .unwrap()
                .iter()
                .filter_map(|c| {
                    Some(agent_executor::SetupContainer {
                        id: c.id.clone(),
                        name: c.name.clone(),
                        workload: c.workload.clone()?,
                    })
                })
                .collect())
        }
        async fn bandwidth(&self, _: &str) -> Result<WorkloadBandwidth, ExecutorError> {
            Err(err("no"))
        }
        async fn rate_limit_applied(&self, _: &str, _: i32) -> Result<bool, ExecutorError> {
            Ok(true)
        }

        async fn rate_limit(&self, _: &str, _: i32) -> Result<(), ExecutorError> {
            Ok(())
        }
        async fn verify_isolation(&self) -> Result<(), ExecutorError> {
            self.point("isolation", false).await;
            Ok(())
        }
        async fn verify_disk_quota(&self) -> Result<(), ExecutorError> {
            Ok(())
        }
        async fn ensure_tenant_network(
            &self,
            g: &TenantNetworkGrant,
        ) -> Result<TenantNetwork, ExecutorError> {
            self.point("network", false).await;
            Ok(g.network())
        }
        async fn tenant_network_subnet(&self, _: &TenantNetwork) -> Result<String, ExecutorError> {
            self.point("subnet", false).await;
            Ok("10.210.0.0/16".into())
        }
        async fn volume_exists(&self, name: &str) -> Result<bool, ExecutorError> {
            self.point("volume_exists", false).await;
            Ok(self.vols.lock().unwrap().iter().any(|v| v.0 == name))
        }
        async fn ensure_volume(&self, name: &str, _s: Option<i64>) -> Result<(), ExecutorError> {
            self.point("ensure_volume", false).await;
            {
                let mut v = self.vols.lock().unwrap();
                if !v.iter().any(|v| v.0 == name) {
                    v.push((name.into(), false));
                }
            }
            self.point("ensure_volume", true).await;
            Ok(())
        }
        async fn remove_volume_securely(&self, name: &str) -> Result<(), ExecutorError> {
            self.point("wipe", false).await;
            if !self.cs.lock().unwrap().is_empty() {
                return Err(err("the volume is in use"));
            }
            self.vols.lock().unwrap().retain(|v| v.0 != name);
            self.point("wipe", true).await;
            Ok(())
        }
    }
    type Placed =
        Result<Option<(PgInstance, agent_core::epoch_fence::EpochFence<String>)>, PgError>;
    struct Finalized;
    impl crate::caller::EpochReader for Finalized {
        fn finalized(&self) -> Result<Observation<String>, PgError> {
            Ok(Observation {
                epoch: 3,
                writer: "agent-a".into(),
                finalized_height: 10,
            })
        }
    }
    async fn go(
        sim: &Sim,
        st: &SecretStore,
        state: &agent_core::local_state::LocalState,
    ) -> Placed {
        let pol = agent_executor::policy_for_tests(&ExecutorSettings {
            tenant_networks: true,
            tenant_network_denied_accounts: Some(vec![]),
            ..Default::default()
        })
        .unwrap();
        let path = crate::caller::DatabasePath {
            genesis: TEST_GENESIS,
            me: "agent-a".into(),
            enabled: true,
            container_bytes: 1 << 30,
            max_staleness_ms: 10_000,
            wall_unix: 1_700_000_000,
            epochs: &Finalized,
            board: None,
            operations: None,
            policy: &pol,
            state,
            max_workloads: 1,
            disk_capacity_bytes: 1 << 30,
        };
        let b = agent_api::proto::DatabaseBlock {
            engine: "postgresql".into(),
            version: 18,
            image: DIGEST.into(),
            members: 1,
            storage_bytes: 1 << 30,
            memory_bytes: 512 << 20,
            nano_cpus: 1_000_000_000,
            pids_limit: 256,
            username: "tenant".into(),
            database: "app".into(),
            server_key: server_identity().2.clone(),
            reuse_lease_id: String::new(),
            group_id: vec![7; 32],
        };
        place(
            sim,
            st,
            &path,
            Some(&b),
            "lease-matrix",
            1_900_000_000,
            [1; 32],
            TenantAccount::from_committed_lease([44; 32]),
            1,
        )
        .await
    }
    /// The Agent's start, then the delivery. `None`: the Agent stopped at the armed point.
    async fn run(
        sim: &Sim,
        st: &SecretStore,
        state: &agent_core::local_state::LocalState,
    ) -> Option<Placed> {
        let agent = async {
            crate::setup_cleanup::clear_unfinished_setups(sim, state)
                .await
                .expect("cleared");
            go(sim, st, state).await
        };
        tokio::select! { biased; r = agent => Some(r), _ = sim.hit.notified() => None }
    }
    fn state() -> agent_core::local_state::LocalState {
        agent_core::local_state::LocalState::open(
            std::env::temp_dir().join(format!("pgdb-matrix-{}", Uuid::new_v4())),
        )
        .unwrap()
    }
    #[tokio::test]
    async fn a_stop_at_any_engine_call_and_a_second_one_in_the_recovery_end_in_one_served_database()
    {
        for after in [false, true] {
            let mut points = 0;
            for first in 1.. {
                // `second` 0: one stop only.
                let mut stopped = false;
                for second in 0.. {
                    let (sim, st, ls) = (Sim::default(), store("matrix"), state());
                    sim.arm(first, after);
                    stopped = run(&sim, &st, &ls).await.is_none();
                    if !stopped {
                        break;
                    }
                    let mut told = sim.last();
                    sim.arm(second, after);
                    if second > 0 {
                        if run(&sim, &st, &ls).await.is_some() {
                            break;
                        }
                        told = format!("{told}, then {}", sim.last());
                        sim.arm(0, after);
                    }
                    let end = run(&sim, &st, &ls).await.expect("not stopped");
                    let id = match end {
                        Ok(Some((instance, _))) => crate::database_secret_key(instance.workload_id),
                        Ok(None) => panic!("{told}: nothing placed"),
                        // The last stop came after the id was stored.
                        Err(error) => panic!("stop (after the call: {after}) at {told}: {error}"),
                    };
                    let kept = ls
                        .workload(&id)
                        .expect("recorded")
                        .container_id
                        .expect("an id");
                    let left: Vec<String> = sim
                        .cs
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|c| c.id.clone())
                        .collect();
                    assert_eq!(
                        left,
                        vec![kept],
                        "{told}: one container, the one the record names"
                    );
                    assert!(
                        sim.vols.lock().unwrap().iter().all(|v| v.1),
                        "{told}: served without its marker"
                    );
                }
                if !stopped {
                    break;
                }
                points += 1;
            }
            assert!(points >= 10, "{points} points");
        }
    }

    #[tokio::test]
    async fn a_recovered_database_is_marked_so_that_no_failed_deploy_withdraws_it() {
        let (sim, st, ls) = (Sim::default(), store("recovered"), state());
        let (instance, _) = go(&sim, &st, &ls).await.unwrap().unwrap();
        assert!(!instance.recovered);
        // It ran; its container was removed by hand and the record forgot it.
        sim.cs.lock().unwrap().clear();
        let id = crate::database_secret_key(instance.workload_id);
        let mut record = ls.workload(&id).unwrap();
        record.container_id = None;
        record.phase = agent_core::local_state::WorkloadPhase::Failed;
        ls.store_workload(&record).unwrap();
        let (instance, _) = go(&sim, &st, &ls).await.unwrap().unwrap();
        assert!(instance.recovered, "its volume was there before");
        // A stopped one is not served again.
        sim.cs.lock().unwrap().clear();
        record.phase = agent_core::local_state::WorkloadPhase::Stopped;
        ls.store_workload(&record).unwrap();
        assert!(matches!(
            go(&sim, &st, &ls).await,
            Err(PgError::AlreadyPlaced)
        ));
        assert!(sim.cs.lock().unwrap().is_empty());
    }
}

/// Suite 93, rows a and b: a database is reached by its name from its own tenant's network, and not
/// from another tenant's network. Ignored by default; the same host as the other real-daemon rows.
#[tokio::test]
#[ignore]
async fn real_path_name_reaches_the_database_only_from_its_own_tenant() {
    use agent_executor::{BollardEngine, ContainerEngine};
    let image = std::env::var("OPENINFRA_PGDB_TEST_IMAGE").expect("set the test image");
    let engine = BollardEngine::connect().unwrap();
    let own = TenantAccount::from_committed_lease([11u8; 32]);
    let other = TenantAccount::from_committed_lease([12u8; 32]);
    let mut s = spec();
    let _row_volume = RowVolume(s.volume_name.clone());
    s.image = image.clone();
    let placement = Placement {
        grant: grant_for(own, true).expect("grant"),
    };
    let st = store("real-name");
    let inst = provision_with_material(
        &engine,
        &st,
        &s,
        "pw-real-name",
        &placement,
        &real_tenant_files("pw-real-name"),
    )
    .await
    .unwrap();
    start_database_and_wait(&engine, &st, &inst).await;
    // The product's own name for this database, the one its certificate and the customer's string carry.
    let name = database_dns_name(s.name_id.unwrap());
    let own_net = {
        let out = std::process::Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}",
                &inst.container_id,
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .find(|n| n.starts_with("openinfra-tenant-"))
            .expect("the database is on a tenant network")
            .to_string()
    };
    let other_net = engine
        .ensure_tenant_network(&grant_for(other, true).expect("grant"))
        .await
        .expect("the other tenant's network");
    let probe = |network: &str| {
        std::process::Command::new("docker")
            .args([
                "run",
                "--rm",
                "--network",
                network,
                "--entrypoint",
                "bash",
                &image,
                "-c",
                &format!("getent hosts {name} >/dev/null && echo resolved"),
            ])
            .output()
            .unwrap()
    };
    let from_own = probe(&own_net);
    assert!(
        String::from_utf8_lossy(&from_own.stdout).contains("resolved"),
        "the name does not resolve from the database's own tenant network"
    );
    let from_other = probe(other_net.name());
    assert!(
        !String::from_utf8_lossy(&from_other.stdout).contains("resolved"),
        "the name resolves from another tenant's network"
    );
    engine.stop(&inst.container_id).await.unwrap();
    engine.remove(&inst.container_id).await.unwrap();
}

/// DP21, real daemon (suite 93, row d): a database's volume is erased after its container was stopped
/// and not removed. The stopped container goes with its database's volume; the volume and its data
/// go; a running container that mounts the volume keeps both. Ignored by default; the same Docker
/// host and image as `real_path_create_attach_remove`.
#[tokio::test]
#[ignore]
async fn real_path_erase_with_a_leftover_stopped_container() {
    use agent_executor::{BollardEngine, ContainerEngine};
    let image = std::env::var("OPENINFRA_PGDB_TEST_IMAGE").expect("set the test image");
    let engine = BollardEngine::connect().unwrap();
    let tenant = TenantAccount::from_committed_lease([9u8; 32]);
    let mut s = spec();
    let _row_volume = RowVolume(s.volume_name.clone());
    s.image = image;
    let placement = Placement {
        grant: grant_for(tenant, true).expect("grant"),
    };
    let inst = provision_with_material(
        &engine,
        &store("real-erase"),
        &s,
        "pw-real-erase",
        &placement,
        &real_tenant_files("pw-real-erase"),
    )
    .await
    .unwrap();
    engine.stop(&inst.container_id).await.unwrap();
    engine
        .remove_volume_securely(&inst.volume_name)
        .await
        .expect("a stopped database container does not keep its volume");
    let container = std::process::Command::new("docker")
        .args(["inspect", &inst.container_id])
        .output()
        .unwrap();
    assert!(
        !container.status.success(),
        "the stopped container is still there"
    );
    let volume = std::process::Command::new("docker")
        .args(["volume", "inspect", &inst.volume_name])
        .output()
        .unwrap();
    assert!(!volume.status.success(), "the volume is still there");
}

/// Starts a database's serving container through the product's own start, then waits until the
/// server answers. Setup leaves the container created: a created container is not attached by name,
/// and an erase treats it as stopped. A row that needs a running database calls this first. On
/// failure it prints the container's state and its last log lines.
async fn start_database_and_wait(
    engine: &agent_executor::BollardEngine,
    st: &SecretStore,
    inst: &PgInstance,
) {
    start(engine, st, &fence_writer(1), inst, 1)
        .await
        .expect("the product start brings the database up");
    let report = |id: &str| {
        let logs = std::process::Command::new("docker")
            .args(["logs", "--tail", "50", id])
            .output()
            .unwrap();
        format!(
            "{}{}",
            String::from_utf8_lossy(&logs.stdout),
            String::from_utf8_lossy(&logs.stderr)
        )
    };
    for _ in 0..60 {
        let ready = std::process::Command::new("docker")
            .args(["exec", &inst.container_id, "pg_isready", "-q"])
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if ready {
            return;
        }
        let running = std::process::Command::new("docker")
            .args(["inspect", "-f", "{{.State.Running}}", &inst.container_id])
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim() == "true")
            .unwrap_or(false);
        if !running {
            panic!(
                "the database stopped before it answered:\n{}",
                report(&inst.container_id)
            );
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    panic!(
        "the database did not answer within 60 s:\n{}",
        report(&inst.container_id)
    );
}

/// DP21, real daemon: a running container that mounts a database's volume keeps the volume and its
/// data, and the erase refuses. Suite 93, row d (the refusal half).
#[tokio::test]
#[ignore]
async fn real_path_erase_refuses_while_a_container_runs_on_the_volume() {
    use agent_executor::{BollardEngine, ContainerEngine};
    let image = std::env::var("OPENINFRA_PGDB_TEST_IMAGE").expect("set the test image");
    let engine = BollardEngine::connect().unwrap();
    let tenant = TenantAccount::from_committed_lease([10u8; 32]);
    let mut s = spec();
    let _row_volume = RowVolume(s.volume_name.clone());
    s.image = image;
    let placement = Placement {
        grant: grant_for(tenant, true).expect("grant"),
    };
    let st = store("real-erase-running");
    let inst = provision_with_material(
        &engine,
        &st,
        &s,
        "pw-real-erase-running",
        &placement,
        &real_tenant_files("pw-real-erase-running"),
    )
    .await
    .unwrap();
    start_database_and_wait(&engine, &st, &inst).await;
    let refused = engine.remove_volume_securely(&inst.volume_name).await;
    assert!(refused.is_err(), "a running database's volume was erased");
    let volume = std::process::Command::new("docker")
        .args(["volume", "inspect", &inst.volume_name])
        .output()
        .unwrap();
    assert!(
        volume.status.success(),
        "the volume of a running database is gone"
    );
    engine.stop(&inst.container_id).await.unwrap();
    engine.remove(&inst.container_id).await.unwrap();
}

mod unowned_volumes {
    use super::*;
    use crate::volumes::{end_unowned, list_unowned};
    use agent_core::local_state::{
        database_volume_name, LocalState, VolumeRetention, WorkloadPhase, WorkloadRecord,
    };

    const NOTED: &str = "pgdb-6f1d2c3e-0000-4000-8000-0000000000aa";
    const OTHER: &str = "pgdb-6f1d2c3e-0000-4000-8000-0000000000bb";

    fn state() -> LocalState {
        let path = std::env::temp_dir().join(format!("pgdb-unowned-{}", uuid::Uuid::new_v4()));
        LocalState::open(path).unwrap()
    }

    fn record(workload_id: &str, phase: WorkloadPhase) -> WorkloadRecord {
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
            phase,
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

    /// The noted database's record, brought to `phase`.
    fn reserved(state: &LocalState, phase: WorkloadPhase) {
        state
            .reserve_workload(&record(NOTED, WorkloadPhase::Starting), 4)
            .unwrap();
        state.store_workload(&record(NOTED, phase)).unwrap();
    }

    fn names(state: &LocalState) -> Vec<String> {
        list_unowned(state)
            .unwrap()
            .into_iter()
            .map(|(_, name)| name)
            .collect()
    }

    fn engine_with(ids: &[&str]) -> FakeEngine {
        let engine = FakeEngine::default();
        *engine.volumes.lock().unwrap() = ids.iter().map(|id| database_volume_name(id)).collect();
        engine
    }

    #[test]
    fn a_noted_volume_is_listed_once_its_database_has_ended() {
        for (phase, listed) in [
            (WorkloadPhase::Running, false),
            (WorkloadPhase::Starting, false),
            (WorkloadPhase::Fenced, false),
            (WorkloadPhase::Stopping, false),
            (WorkloadPhase::Stopped, true),
            (WorkloadPhase::Failed, true),
            (WorkloadPhase::Lost, true),
            (WorkloadPhase::Retained, true),
        ] {
            let state = state();
            state.note_unowned_database_volume(NOTED).unwrap();
            reserved(&state, phase);
            assert_eq!(!names(&state).is_empty(), listed, "{phase:?}");
        }
        let state = state();
        state.note_unowned_database_volume(NOTED).unwrap();
        assert_eq!(names(&state), [database_volume_name(NOTED)], "no record");
        state
            .begin_volume_retention(
                NOTED,
                &VolumeRetention {
                    tenant: [7; 32],
                    volume_name: database_volume_name(NOTED),
                    retained_until: Some(1),
                    volume_bytes: 1,
                    chain_period_secs: 0,
                    chain_until: None,
                },
            )
            .unwrap();
        assert!(names(&state).is_empty(), "a retention entry owns it");
    }

    #[tokio::test]
    async fn only_the_named_volume_goes_and_its_note_with_it() {
        let state = state();
        let engine = engine_with(&[NOTED, OTHER]);
        state.note_unowned_database_volume(NOTED).unwrap();
        reserved(&state, WorkloadPhase::Retained);
        let (name, other) = (database_volume_name(NOTED), database_volume_name(OTHER));

        assert!(end_unowned(&engine, &state, &name, &other).await.is_err());
        // Docker holds it, and this Agent never noted it: another Agent's, or a lost record's.
        assert!(end_unowned(&engine, &state, &other, &other).await.is_err());
        assert!(engine.removed.lock().unwrap().is_empty());

        // A wipe that is refused keeps the note, so the command can be run again.
        engine.refused_wipes.lock().unwrap().push(name.clone());
        assert!(end_unowned(&engine, &state, &name, &name).await.is_err());
        assert_eq!(names(&state), std::slice::from_ref(&name));
        engine.refused_wipes.lock().unwrap().clear();

        end_unowned(&engine, &state, &name, &name).await.unwrap();
        assert_eq!(*engine.removed.lock().unwrap(), std::slice::from_ref(&name));
        assert_eq!(*engine.volumes.lock().unwrap(), [other]);
        assert!(state.unowned_database_volumes().unwrap().is_empty());
        assert!(end_unowned(&engine, &state, &name, &name).await.is_err());
    }

    #[tokio::test]
    async fn a_volume_without_the_agents_label_is_kept() {
        let state = state();
        let engine = engine_with(&[]);
        state.note_unowned_database_volume(NOTED).unwrap();
        let name = database_volume_name(NOTED);
        assert!(end_unowned(&engine, &state, &name, &name).await.is_err());
        assert!(engine.removed.lock().unwrap().is_empty());
        assert_eq!(names(&state), [name]);
    }
}
