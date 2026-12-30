//! The tenant log switch (ADR-053 OW1b). Off by default: with the switch off the Agent's deploy path is
//! exactly what it was. With it on, every setting the log path needs must be present at start, or the
//! Agent refuses to start with the list of what is missing. A log fault never stops or delays a container.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_chain::granted_store::Backoff;
use agent_chain::observation_pipeline::{PipelineConfig, PipelineSlots, MAX_PIPELINES};
use agent_core::composite::CompositeKeyPair;
use agent_executor::WorkloadObserver;
use bollard::Docker;

use crate::log_observer::LogObserver;
use crate::log_starter::{LogSources, LogStarter, StarterConfig};

/// The environment variable that turns tenant log capture on.
pub const SWITCH_VAR: &str = "OPENINFRA_TENANT_LOGS_ENABLED";

/// An observer the executor is given before the log sources exist. The executor takes its observer at
/// construction, but the sources need the delivery, which is built later in the start. Until `set` is
/// called, the calls are remembered (SG78): a container running at the start, or saved before the
/// sources exist, is told to the real observer when it is set. A switch that is off gives none of this.
#[derive(Default)]
pub struct LateObserver {
    inner: Mutex<LateState>,
}

#[derive(Default)]
struct LateState {
    observer: Option<Arc<dyn WorkloadObserver>>,
    /// workload -> (lease, container) of each container told before `set` and not yet ended.
    running: BTreeMap<String, (u64, String)>,
}

impl LateObserver {
    /// Installs the real observer and tells it what was remembered. Called once. Under the same lock
    /// as the calls, so no call falls between the replay and the install.
    pub fn set(&self, observer: Arc<dyn WorkloadObserver>) -> bool {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.observer.is_some() {
            return false;
        }
        for (workload, (lease, container)) in std::mem::take(&mut state.running) {
            observer.running(&workload, lease, &container);
        }
        state.observer = Some(observer);
        true
    }

    /// Whether the real observer is installed.
    pub fn is_set(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .observer
            .is_some()
    }
}

impl WorkloadObserver for LateObserver {
    fn running(&self, workload_id: &str, lease_id: u64, container_id: &str) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.observer.as_ref() {
            Some(observer) => observer.running(workload_id, lease_id, container_id),
            None => {
                state.running.insert(
                    workload_id.to_string(),
                    (lease_id, container_id.to_string()),
                );
            }
        }
    }

    fn ended(&self, workload_id: &str) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.observer.as_ref() {
            Some(observer) => observer.ended(workload_id),
            None => {
                state.running.remove(workload_id);
            }
        }
    }
}

/// Whether the switch variable is on in this process's environment.
pub fn enabled_from_env() -> bool {
    switch_on(std::env::var(SWITCH_VAR).ok().as_deref())
}

/// The tenant metrics switch. Off by default, and it needs the log switch: metrics are written on the
/// lease's session, which exists only with logs on.
pub const METRICS_SWITCH_VAR: &str = "OPENINFRA_TENANT_METRICS_ENABLED";

pub fn metrics_enabled_from_env() -> bool {
    switch_on(std::env::var(METRICS_SWITCH_VAR).ok().as_deref())
}

/// The observer that starts a lease's log session for each container, over the given sources. The
/// pipeline limit is the executor's own (MAX_PIPELINES), so a lease never starts more than the process
/// may run. The pipeline's queue and batch sizes are the starter's defaults for one stream.
/// What the observer is built from: the sources, the process's Docker and engine, the Agent's keys and
/// its state folder, and whether metrics are on.
pub struct ObserverInputs {
    pub sources: Arc<dyn LogSources>,
    pub docker: Docker,
    pub engine: Option<Arc<dyn agent_executor::ContainerEngine>>,
    pub signer: Arc<CompositeKeyPair>,
    pub ed25519_seed: [u8; 32],
    pub agent: [u8; 32],
    pub base_dir: PathBuf,
    pub runtime: tokio::runtime::Handle,
    pub metrics: bool,
}

pub fn build_observer(inputs: ObserverInputs) -> LogObserver {
    let ObserverInputs {
        sources,
        docker,
        engine,
        signer,
        ed25519_seed,
        agent,
        base_dir,
        runtime,
        metrics,
    } = inputs;
    let starter = LogStarter::new(
        sources,
        docker,
        engine,
        Arc::new(PipelineSlots::new(MAX_PIPELINES)),
        StarterConfig {
            agent,
            ed25519_seed,
            signer,
            base_dir,
            pipeline: PipelineConfig {
                queue_capacity: 1024,
                batch_records: 256,
                flush_interval: Duration::from_secs(1),
            },
            backoff: Backoff::default(),
            metrics,
        },
        runtime,
    );
    LogObserver::new(Arc::new(starter))
}

/// With the switch on, the observer must be installed once the start is done. A switch that is on
/// with no observer would log nothing, so that is a refusal to start, not a silent state.
pub fn ensure_observer(enabled: bool, installed: bool) -> Result<(), String> {
    if enabled && !installed {
        Err(format!(
            "{SWITCH_VAR} is on, but the log observer was not installed: the Agent would log nothing. Refusing to start."
        ))
    } else {
        Ok(())
    }
}

/// What the log path needs from this Agent's start, as the start path finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogInputs {
    /// Whether the switch variable is set to a true value.
    pub enabled: bool,
    /// A chain source is configured (chain_mode verify or pull): the grant and the directory come from it.
    pub chain_source: bool,
    /// The storage mailboxes the Agent reads grants from (at least one).
    pub storage_mailboxes: usize,
    /// The base folder for the stream folders, when the Agent has one.
    pub base_dir: Option<std::path::PathBuf>,
    /// The encryption key of the delivery exists: without it no grant can be opened.
    pub encryption_key: bool,
    /// The Agent runs in pull mode: the log path reads its grants through the pull delivery (SG79).
    pub pull: bool,
    /// The Agent has an account on the chain: its batches are signed by its present identity (SG79).
    pub chain_account: bool,
}

/// Reads the switch. Only "1", "true", "yes" and "on" (any case) turn it on; anything else, or no value,
/// is off.
pub fn switch_on(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|value| value.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// The settings-to-check path main calls at start: the config as the real loader reads it, and the
/// facts only the start knows (the switch, the chain source, the encryption key).
pub fn check_for_start(
    config: &agent_core::AgentConfig,
    enabled: bool,
    chain_source: bool,
    encryption_key: bool,
    chain_account: bool,
) -> Result<(), String> {
    check_at_start(&LogInputs {
        enabled,
        chain_source,
        storage_mailboxes: config.chain.mailboxes.len(),
        base_dir: config
            .executor
            .state_path
            .parent()
            .map(|dir| dir.to_path_buf()),
        encryption_key,
        pull: config.chain.chain_mode == agent_core::ChainMode::Pull,
        chain_account,
    })
}

/// Checks the settings for a start. `Ok(())` when the switch is off, and when it is on and all is
/// present. Otherwise the message names each missing setting, so an operator can fix it at once.
pub fn check_at_start(inputs: &LogInputs) -> Result<(), String> {
    if !inputs.enabled {
        return Ok(());
    }
    let mut missing = Vec::new();
    if !inputs.chain_source {
        missing.push("a chain source (chain.chain_mode must be verify or pull)");
    }
    if inputs.storage_mailboxes == 0 {
        missing.push("at least one storage mailbox the Agent reads grants from");
    }
    if inputs.base_dir.is_none() {
        missing.push("a base folder for the log streams");
    }
    if !inputs.encryption_key {
        missing.push("an encryption key for the delivery (chain.encryption_key_path)");
    }
    if !inputs.pull {
        missing.push("chain.chain_mode set to pull (verify mode does not start the log path)");
    }
    if !inputs.chain_account {
        missing.push("an account on the chain for this Agent (its identity must be registered)");
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{SWITCH_VAR} is on, but this Agent is missing: {}. Set them, or turn the switch off.",
            missing.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts what the executor tells it.
    #[derive(Default)]
    struct Counting(std::sync::atomic::AtomicUsize);

    impl WorkloadObserver for Counting {
        fn running(&self, _workload_id: &str, _lease_id: u64, _container_id: &str) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn ended(&self, _workload_id: &str) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn a_switch_on_with_no_observer_refuses_the_start() {
        assert!(
            ensure_observer(false, false).is_ok(),
            "off: nothing to install"
        );
        assert!(ensure_observer(true, true).is_ok());
        let error = ensure_observer(true, false).unwrap_err();
        assert!(error.contains("OPENINFRA_TENANT_LOGS_ENABLED"));
        assert!(error.contains("Refusing to start"));
    }

    #[test]
    fn a_container_running_before_the_install_is_told_once_when_it_is_installed() {
        let late = LateObserver::default();
        // A container saved as running before the sources exist, and then saved again on resume.
        late.running("w1", 1, "c1");
        late.running("w1", 1, "c1");
        // One that ended before the install is not told at all.
        late.running("w2", 2, "c2");
        late.ended("w2");
        let real = Arc::new(Counting::default());
        assert!(late.set(Arc::clone(&real) as Arc<dyn WorkloadObserver>));
        assert_eq!(
            real.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "w1 once, w2 not at all"
        );
        assert!(
            !late.set(Arc::clone(&real) as Arc<dyn WorkloadObserver>),
            "a second install is refused"
        );
    }

    #[test]
    fn a_late_observer_does_nothing_until_its_sources_are_set() {
        let late = LateObserver::default();
        late.running("w", 1, "c");
        late.ended("w");
        let real = Arc::new(Counting::default());
        assert!(late.set(Arc::clone(&real) as Arc<dyn WorkloadObserver>));
        late.running("w", 1, "c");
        assert_eq!(
            real.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "only the call after set"
        );
    }

    fn full() -> LogInputs {
        LogInputs {
            enabled: true,
            chain_source: true,
            storage_mailboxes: 2,
            base_dir: Some(std::path::PathBuf::from("/var/lib/openinfra")),
            encryption_key: true,
            pull: true,
            chain_account: true,
        }
    }

    #[test]
    fn the_switch_is_off_unless_it_is_asked_for() {
        assert!(!switch_on(None));
        assert!(!switch_on(Some("")));
        assert!(!switch_on(Some("0")));
        assert!(!switch_on(Some("off")));
        assert!(switch_on(Some("1")));
        assert!(switch_on(Some(" TRUE ")));
        assert!(switch_on(Some("on")));
    }

    #[test]
    fn with_the_switch_off_nothing_is_checked() {
        let inputs = LogInputs {
            enabled: false,
            chain_source: false,
            storage_mailboxes: 0,
            base_dir: None,
            encryption_key: true,
            pull: true,
            chain_account: true,
        };
        assert_eq!(check_at_start(&inputs), Ok(()));
    }

    #[test]
    fn with_the_switch_on_and_everything_present_the_start_goes_on() {
        assert_eq!(check_at_start(&full()), Ok(()));
    }

    #[test]
    fn a_missing_setting_refuses_the_start_and_names_it() {
        let mut inputs = full();
        inputs.chain_source = false;
        let error = check_at_start(&inputs).unwrap_err();
        assert!(error.contains("OPENINFRA_TENANT_LOGS_ENABLED"));
        assert!(error.contains("a chain source"));
        assert!(!error.contains("mailbox"));
    }

    #[test]
    fn every_missing_setting_is_named_at_once() {
        let inputs = LogInputs {
            enabled: true,
            chain_source: false,
            storage_mailboxes: 0,
            base_dir: None,
            encryption_key: true,
            pull: true,
            chain_account: true,
        };
        let error = check_at_start(&inputs).unwrap_err();
        assert!(error.contains("a chain source"));
        assert!(error.contains("storage mailbox"));
        assert!(error.contains("base folder"));
    }
}
