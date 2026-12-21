use super::*;
use agent_core::epoch_fence::Observation;
use agent_executor::{ContainerObservation, WorkloadBandwidth};
use async_trait::async_trait;
use std::sync::Mutex;

const DIGEST: &str =
    "postgres@sha256:0000000000000000000000000000000000000000000000000000000000000001";

#[derive(Default)]
struct FakeEngine {
    created: Mutex<Vec<ContainerSpec>>,
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl ContainerEngine for FakeEngine {
    async fn create(&self, spec: &ContainerSpec) -> Result<String, ExecutorError> {
        self.calls.lock().unwrap().push("create".into());
        self.created.lock().unwrap().push(spec.clone());
        Ok("c-1".into())
    }
    async fn start(&self, _id: &str) -> Result<(), ExecutorError> {
        self.calls.lock().unwrap().push("start".into());
        Ok(())
    }
    async fn stop(&self, _id: &str) -> Result<(), ExecutorError> {
        self.calls.lock().unwrap().push("stop".into());
        Ok(())
    }
    async fn inspect(&self, _id: &str) -> Result<ContainerObservation, ExecutorError> {
        Ok(ContainerObservation {
            running: false,
            status: "exited".into(),
        })
    }
    async fn remove(&self, _id: &str) -> Result<(), ExecutorError> {
        self.calls.lock().unwrap().push("remove".into());
        Ok(())
    }
    async fn bandwidth(&self, _id: &str) -> Result<WorkloadBandwidth, ExecutorError> {
        Err(ExecutorError::Engine("not used".into()))
    }
    async fn rate_limit(&self, _id: &str, _mbps: i32) -> Result<(), ExecutorError> {
        Ok(())
    }
    async fn ensure_volume(&self, _name: &str) -> Result<(), ExecutorError> {
        Ok(())
    }
}

fn store(tag: &str) -> SecretStore {
    // Memory-backed in production; tests use /dev/shm, which is tmpfs here.
    let base =
        std::path::PathBuf::from("/dev/shm").join(format!("pgdb-test-{tag}-{}", Uuid::new_v4()));
    SecretStore::new(base)
}

fn spec() -> PgSpec {
    PgSpec {
        workload_id: Uuid::new_v4(),
        image: DIGEST.to_string(),
        volume_name: "openinfra-pg-data".into(),
        memory_bytes: 512 * 1024 * 1024,
        nano_cpus: 1_000_000_000,
        pids_limit: 256,
        username: "tenant".into(),
        database: "app".into(),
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

#[test]
fn spec_carries_the_password_path_and_never_the_password() {
    let s = spec();
    let cs = container_spec(&s, "/tmp/x".into());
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

#[tokio::test]
async fn provision_stores_the_password_as_a_file_and_creates_once() {
    let engine = FakeEngine::default();
    let st = store("prov");
    let s = spec();
    let inst = provision(&engine, &st, &s, "pw-secret-value")
        .await
        .unwrap();
    assert_eq!(inst.container_id, "c-1");
    let created = engine.created.lock().unwrap();
    let dir = created[0].secrets_dir.clone().unwrap();
    let file = std::fs::read(dir.join(PASSWORD_SECRET_NAME)).unwrap();
    assert_eq!(file, b"pw-secret-value");
    assert!(!created[0].env.join("\n").contains("pw-secret-value"));
}

#[tokio::test]
async fn a_tag_image_never_reaches_the_engine() {
    let engine = FakeEngine::default();
    let mut s = spec();
    s.image = "postgres:16".into();
    assert!(matches!(
        provision(&engine, &store("tag"), &s, "pw").await,
        Err(PgError::Refused(_))
    ));
    assert!(engine.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn start_is_refused_when_the_fence_forbids_writes() {
    let engine = FakeEngine::default();
    let st = store("fence");
    let s = spec();
    let inst = provision(&engine, &st, &s, "pw").await.unwrap();
    // No verified epoch at all: the start must not reach the engine.
    let empty = EpochFence::new("agent-a".to_string(), 10_000);
    assert!(matches!(
        start(&engine, &empty, &inst, 0).await,
        Err(PgError::Fenced(Refusal::NoVerifiedEpoch))
    ));
    assert!(!engine.calls.lock().unwrap().contains(&"start".to_string()));
}

#[tokio::test]
async fn start_proceeds_for_the_named_writer_and_stop_cleans_up() {
    let engine = FakeEngine::default();
    let st = store("ok");
    let s = spec();
    let inst = provision(&engine, &st, &s, "pw").await.unwrap();
    start(&engine, &fence_writer(2), &inst, 1).await.unwrap();
    stop(&engine, &st, &inst).await.unwrap();
    let calls = engine.calls.lock().unwrap().clone();
    assert_eq!(calls, vec!["create", "start", "stop", "remove"]);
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
        assert_eq!(
            std::fs::read_to_string(&p.state_file).unwrap(),
            "secret-written"
        );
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
