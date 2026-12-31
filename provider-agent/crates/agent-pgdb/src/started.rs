//! The security-group step of every managed database start (ADR-058, ADR-035 §3).
//!
//! A database container is started by three paths: the start loop, the restart of a fenced database by
//! the gate pass, and `lib::start`. All of them call `start` on the engine they are given, so the engine
//! the admission holds is this wrapper: its `start` runs the hook after the container is observed
//! running, and the start returns only when the hook has succeeded. With no hook, `start` refuses before
//! the engine is called, so a start cannot skip the step. Like an ordinary start, the container runs
//! before its groups are applied; a container is never reported Running before them.

use std::sync::Arc;

use agent_core::gate::StartMounts;
use agent_core::local_state::SecurityGroupRule;
use agent_core::TenantAccount;
use agent_executor::{
    ContainerCounters, ContainerEngine, ContainerObservation, ContainerSpec, ExecutorError,
    SetupContainer, TenantNetwork, TenantNetworkGrant, WorkloadBandwidth,
};

/// What runs after a database container has started and is observed running: the tenant's security
/// groups, then the tenant record's Running. An `Err` means the container must not run; the hook has
/// stopped it (its data stays).
#[async_trait::async_trait]
pub trait StartedHook: Send + Sync {
    /// Before the start: the groups are owed again, whatever Docker answers next. An error starts nothing.
    async fn starting(&self, container_id: &str) -> Result<(), String>;
    async fn started(&self, container_id: &str) -> Result<(), String>;
}

/// An engine whose `start` of a database container runs the hook before it returns.
pub struct GuardedEngine {
    inner: Arc<dyn ContainerEngine>,
    hook: Option<Arc<dyn StartedHook>>,
}

impl GuardedEngine {
    /// `hook` `None` refuses every start: nothing is started without the step.
    pub fn new(inner: Arc<dyn ContainerEngine>, hook: Option<Arc<dyn StartedHook>>) -> Self {
        Self { inner, hook }
    }
}

#[async_trait::async_trait]
impl ContainerEngine for GuardedEngine {
    async fn create(&self, spec: &ContainerSpec) -> Result<String, ExecutorError> {
        self.inner.create(spec).await
    }

    async fn start(
        &self,
        container_id: &str,
        mounts: StartMounts<'_>,
    ) -> Result<(), ExecutorError> {
        // a container Docker itself reports as having no network (the one-shot setup run of a database)
        // has no tenant network and no groups to give, so the hook has nothing to do for it. Any other
        // container, or one whose network cannot be read, still needs the hook.
        if matches!(
            self.inner.network_mode(container_id).await.as_deref(),
            Ok("none")
        ) {
            return self.inner.start(container_id, mounts).await;
        }
        let Some(hook) = self.hook.as_ref() else {
            return Err(ExecutorError::Engine(
                "no tenant security-group step is set: a managed database is not started"
                    .to_string(),
            ));
        };
        // Any failure after the call to start (Docker may have started the container) stops it again, so a
        // container is never left running without its groups.
        hook.starting(container_id).await.map_err(|reason| {
            ExecutorError::Engine(format!("the start is not recorded: {reason}"))
        })?;
        let confirmed = match self.inner.start(container_id, mounts).await {
            Err(error) => Err(error),
            Ok(()) => match self.inner.inspect(container_id).await {
                Err(error) => Err(error),
                Ok(observed) if !observed.running => {
                    Err(ExecutorError::StateConfirmation(container_id.to_string()))
                }
                Ok(_) => hook.started(container_id).await.map_err(|reason| {
                    ExecutorError::Engine(format!(
                        "the tenant's security groups are not applied: {reason}"
                    ))
                }),
            },
        };
        if let Err(error) = confirmed {
            // The hook stops a container it cannot give its groups; this makes sure it is down.
            let _ = self.inner.stop(container_id).await;
            return Err(error);
        }
        Ok(())
    }

    async fn stop(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.inner.stop(container_id).await
    }

    async fn network_mode(&self, container_id: &str) -> Result<String, ExecutorError> {
        self.inner.network_mode(container_id).await
    }

    async fn wait_exit(
        &self,
        container_id: &str,
        timeout: std::time::Duration,
    ) -> Result<Option<i64>, ExecutorError> {
        self.inner.wait_exit(container_id, timeout).await
    }

    async fn inspect(&self, container_id: &str) -> Result<ContainerObservation, ExecutorError> {
        self.inner.inspect(container_id).await
    }

    async fn made_for(
        &self,
        name: &str,
        workload_id: &str,
    ) -> Result<Option<String>, ExecutorError> {
        self.inner.made_for(name, workload_id).await
    }

    async fn never_started(&self, container_id: &str) -> Result<bool, ExecutorError> {
        self.inner.never_started(container_id).await
    }

    async fn exited_cleanly(&self, container_id: &str) -> Result<bool, ExecutorError> {
        self.inner.exited_cleanly(container_id).await
    }

    async fn remove(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.inner.remove(container_id).await
    }

    async fn remove_keeping_volumes(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.inner.remove_keeping_volumes(container_id).await
    }

    async fn remove_image_reference(&self, reference: &str) -> Result<(), ExecutorError> {
        self.inner.remove_image_reference(reference).await
    }

    async fn image_references(&self) -> Result<Vec<String>, ExecutorError> {
        self.inner.image_references().await
    }

    async fn image_user_uid(&self, image: &str, user: &str) -> Result<Option<u32>, ExecutorError> {
        self.inner.image_user_uid(image, user).await
    }

    async fn image_user_gid(&self, image: &str, user: &str) -> Result<Option<u32>, ExecutorError> {
        self.inner.image_user_gid(image, user).await
    }

    async fn remove_workload_volumes(&self, workload_id: &str) -> Result<(), ExecutorError> {
        self.inner.remove_workload_volumes(workload_id).await
    }

    async fn bandwidth(&self, container_id: &str) -> Result<WorkloadBandwidth, ExecutorError> {
        self.inner.bandwidth(container_id).await
    }

    async fn counters(&self, container_id: &str) -> Result<ContainerCounters, ExecutorError> {
        self.inner.counters(container_id).await
    }

    async fn rate_limit_applied(
        &self,
        container_id: &str,
        egress_mbps: i32,
    ) -> Result<bool, ExecutorError> {
        self.inner
            .rate_limit_applied(container_id, egress_mbps)
            .await
    }

    async fn rate_limit(&self, container_id: &str, egress_mbps: i32) -> Result<(), ExecutorError> {
        self.inner.rate_limit(container_id, egress_mbps).await
    }

    async fn apply_security_groups(
        &self,
        container_id: &str,
        rules: &[SecurityGroupRule],
    ) -> Result<(), ExecutorError> {
        self.inner.apply_security_groups(container_id, rules).await
    }

    async fn check_security_groups(&self) -> Result<(), ExecutorError> {
        self.inner.check_security_groups().await
    }

    async fn security_groups_in_place(&self, container_id: &str) -> Result<bool, ExecutorError> {
        self.inner.security_groups_in_place(container_id).await
    }

    async fn verify_isolation(&self) -> Result<(), ExecutorError> {
        self.inner.verify_isolation().await
    }

    async fn ensure_tenant_network(
        &self,
        grant: &TenantNetworkGrant,
    ) -> Result<TenantNetwork, ExecutorError> {
        self.inner.ensure_tenant_network(grant).await
    }

    async fn tenant_network_subnet(
        &self,
        network: &TenantNetwork,
    ) -> Result<String, ExecutorError> {
        self.inner.tenant_network_subnet(network).await
    }

    async fn container_tenant_subnet(&self, container_id: &str) -> Result<String, ExecutorError> {
        self.inner.container_tenant_subnet(container_id).await
    }

    async fn remove_tenant_network(&self, tenant: TenantAccount) -> Result<(), ExecutorError> {
        self.inner.remove_tenant_network(tenant).await
    }

    async fn tenant_networks(&self) -> Result<Vec<TenantAccount>, ExecutorError> {
        self.inner.tenant_networks().await
    }

    async fn verify_disk_quota(&self) -> Result<(), ExecutorError> {
        self.inner.verify_disk_quota().await
    }

    async fn ensure_volume(
        &self,
        name: &str,
        size_bytes: Option<i64>,
    ) -> Result<(), ExecutorError> {
        self.inner.ensure_volume(name, size_bytes).await
    }

    async fn kept_volumes(&self) -> Result<Vec<String>, ExecutorError> {
        self.inner.kept_volumes().await
    }

    async fn remove_volume_securely(&self, name: &str) -> Result<(), ExecutorError> {
        self.inner.remove_volume_securely(name).await
    }

    async fn volume_exists(&self, name: &str) -> Result<bool, ExecutorError> {
        self.inner.volume_exists(name).await
    }

    async fn database_setup_containers(&self) -> Result<Vec<SetupContainer>, ExecutorError> {
        self.inner.database_setup_containers().await
    }

    async fn volume_is_managed(&self, name: &str) -> Result<bool, ExecutorError> {
        self.inner.volume_is_managed(name).await
    }

    async fn log_tail(&self, container_id: &str, lines: usize) -> Result<String, ExecutorError> {
        self.inner.log_tail(container_id, lines).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::gate::StartMounts;
    use std::sync::Mutex;

    /// Records the engine calls in order. Its containers come up running, as Docker reports them.
    #[derive(Default)]
    struct Recording {
        calls: Mutex<Vec<String>>,
        /// The start errors after Docker has started the container.
        start_fails: bool,
        /// The inspect after the start errors.
        inspect_fails: bool,
    }

    impl Recording {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl ContainerEngine for Recording {
        async fn create(&self, _spec: &ContainerSpec) -> Result<String, ExecutorError> {
            Err(ExecutorError::Engine("not used".into()))
        }
        async fn start(&self, _id: &str, _mounts: StartMounts<'_>) -> Result<(), ExecutorError> {
            self.calls.lock().unwrap().push("start".into());
            if self.start_fails {
                return Err(ExecutorError::Engine("the start errored".into()));
            }
            Ok(())
        }
        async fn database_setup_containers(&self) -> Result<Vec<SetupContainer>, ExecutorError> {
            Ok(Vec::new())
        }
        async fn network_mode(&self, id: &str) -> Result<String, ExecutorError> {
            Ok(if id.starts_with("setup") {
                "none"
            } else {
                "bridge"
            }
            .into())
        }
        async fn stop(&self, _id: &str) -> Result<(), ExecutorError> {
            self.calls.lock().unwrap().push("stop".into());
            Ok(())
        }
        async fn inspect(&self, _id: &str) -> Result<ContainerObservation, ExecutorError> {
            self.calls.lock().unwrap().push("inspect".into());
            if self.inspect_fails {
                return Err(ExecutorError::Engine("the inspect errored".into()));
            }
            Ok(ContainerObservation {
                running: true,
                status: "running".into(),
            })
        }
        async fn remove(&self, _id: &str) -> Result<(), ExecutorError> {
            Ok(())
        }
        async fn remove_keeping_volumes(&self, _id: &str) -> Result<(), ExecutorError> {
            Ok(())
        }
        async fn remove_image_reference(&self, _r: &str) -> Result<(), ExecutorError> {
            Ok(())
        }
        async fn image_references(&self) -> Result<Vec<String>, ExecutorError> {
            Ok(Vec::new())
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
    }

    /// The recovery of a database whose setup is complete lists the containers through this wrapper.
    #[tokio::test]
    async fn the_wrapper_lists_the_setup_containers_of_the_engine_under_it() {
        let engine = GuardedEngine::new(Arc::new(Recording::default()), None);
        assert!(engine
            .database_setup_containers()
            .await
            .expect("the list of the engine under it")
            .is_empty());
    }

    /// The step the executor runs in production: records its call in the same log as the engine.
    struct Hook {
        log: Arc<Recording>,
        fail: bool,
        owe_fails: bool,
    }

    #[async_trait::async_trait]
    impl StartedHook for Hook {
        async fn starting(&self, _id: &str) -> Result<(), String> {
            self.log.calls.lock().unwrap().push("owe".into());
            if self.owe_fails {
                Err("the owed groups are not recorded".into())
            } else {
                Ok(())
            }
        }
        async fn started(&self, _id: &str) -> Result<(), String> {
            self.log.calls.lock().unwrap().push("groups".into());
            if self.fail {
                Err("the groups could not be installed".into())
            } else {
                Ok(())
            }
        }
    }

    /// The same log, for an engine with a failing start or inspect.
    fn failing(start_fails: bool, inspect_fails: bool) -> Arc<Recording> {
        Arc::new(Recording {
            start_fails,
            inspect_fails,
            ..Default::default()
        })
    }

    fn guarded(log: &Arc<Recording>, fail: Option<bool>) -> GuardedEngine {
        let hook: Option<Arc<dyn StartedHook>> = fail.map(|fail| {
            Arc::new(Hook {
                log: Arc::clone(log),
                fail,
                owe_fails: false,
            }) as Arc<dyn StartedHook>
        });
        GuardedEngine::new(Arc::clone(log) as Arc<dyn ContainerEngine>, hook)
    }

    #[tokio::test]
    async fn a_start_with_no_hook_refuses_before_the_engine_is_called() {
        let log = Arc::new(Recording::default());
        let engine = guarded(&log, None);
        assert!(engine.start("c", StartMounts::NoVolumes).await.is_err());
        assert!(log.calls().is_empty(), "{:?}", log.calls());
    }

    #[tokio::test]
    async fn the_groups_are_applied_after_the_container_runs_and_before_the_start_returns() {
        let log = Arc::new(Recording::default());
        let engine = guarded(&log, Some(false));
        engine.start("c", StartMounts::NoVolumes).await.unwrap();
        assert_eq!(log.calls(), ["owe", "start", "inspect", "groups"]);
    }

    #[tokio::test]
    async fn a_failed_group_step_leaves_the_container_stopped_and_the_start_failed() {
        let log = Arc::new(Recording::default());
        let engine = guarded(&log, Some(true));
        assert!(engine.start("c", StartMounts::NoVolumes).await.is_err());
        assert_eq!(log.calls(), ["owe", "start", "inspect", "groups", "stop"]);
    }

    /// the groups are owed before the container starts, so a start that Docker cannot answer for runs
    /// with a record that says its groups are owed.
    #[tokio::test]
    async fn dp71_the_owed_groups_are_recorded_before_the_container_starts() {
        let log = Arc::new(Recording::default());
        let engine = guarded(&log, Some(false));
        engine.start("c", StartMounts::NoVolumes).await.unwrap();
        assert_eq!(log.calls(), ["owe", "start", "inspect", "groups"]);
    }

    /// a start whose groups are not owed on record starts nothing.
    #[tokio::test]
    async fn dp71_an_owed_step_that_fails_starts_nothing() {
        let log = Arc::new(Recording::default());
        let hook: Arc<dyn StartedHook> = Arc::new(Hook {
            log: Arc::clone(&log),
            fail: false,
            owe_fails: true,
        });
        let engine = GuardedEngine::new(Arc::clone(&log) as Arc<dyn ContainerEngine>, Some(hook));
        assert!(engine.start("c", StartMounts::NoVolumes).await.is_err());
        assert_eq!(
            log.calls(),
            ["owe"],
            "the container was started without its owed record"
        );
    }

    /// an inspect that fails after the start leaves the container stopped, with no groups.
    #[tokio::test]
    async fn dp55_a_failed_inspect_after_the_start_stops_the_container() {
        let log = failing(false, true);
        let engine = guarded(&log, Some(false));
        assert!(engine.start("c", StartMounts::NoVolumes).await.is_err());
        assert!(
            log.calls().contains(&"stop".to_string()),
            "{:?}",
            log.calls()
        );
        assert!(!log.calls().contains(&"groups".to_string()));
    }

    /// a start that errors after Docker started the container leaves it stopped.
    #[tokio::test]
    async fn dp55_a_failed_start_after_docker_started_stops_the_container() {
        let log = failing(true, false);
        let engine = guarded(&log, Some(false));
        assert!(engine.start("c", StartMounts::NoVolumes).await.is_err());
        assert!(
            log.calls().contains(&"stop".to_string()),
            "{:?}",
            log.calls()
        );
    }

    #[tokio::test]
    async fn a_restart_goes_through_the_group_step_again() {
        let log = Arc::new(Recording::default());
        let engine = guarded(&log, Some(false));
        engine.start("c", StartMounts::NoVolumes).await.unwrap();
        engine.start("c", StartMounts::NoVolumes).await.unwrap();
        let groups = log.calls().iter().filter(|c| *c == "groups").count();
        assert_eq!(groups, 2);
    }

    /// through the real wrapper with no hook, a container Docker reports as having no network starts;
    /// a container on a network is still refused without the hook.
    #[tokio::test]
    async fn a_setup_run_with_no_network_starts_without_the_hook_and_a_server_does_not() {
        let log = Arc::new(Recording::default());
        let engine = GuardedEngine::new(log.clone(), None);
        engine
            .start("setup-1", StartMounts::Volumes(&[]))
            .await
            .expect("a run Docker reports as having no network starts");
        assert!(
            engine
                .start("c-1", StartMounts::Volumes(&[]))
                .await
                .is_err(),
            "a container on a network is refused without the hook"
        );
        let starts = log.calls().iter().filter(|c| c.as_str() == "start").count();
        assert_eq!(starts, 1, "only the setup run reached the engine's start");
    }
}
