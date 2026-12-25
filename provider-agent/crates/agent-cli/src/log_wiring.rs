//! The tenant log switch (ADR-053 OW1b). Off by default: with the switch off the Agent's deploy path is
//! exactly what it was. With it on, every setting the log path needs must be present at start, or the
//! Agent refuses to start with the list of what is missing. A log fault never stops or delays a container.

use std::sync::{Arc, OnceLock};

use std::path::PathBuf;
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
/// called, every call is a no-op, so a switch that is off changes nothing (ADR-053 OW1b).
#[derive(Default)]
pub struct LateObserver {
    inner: OnceLock<Arc<dyn WorkloadObserver>>,
}

impl LateObserver {
    /// Installs the real observer. Called once, when the log sources are built.
    pub fn set(&self, observer: Arc<dyn WorkloadObserver>) -> bool {
        self.inner.set(observer).is_ok()
    }

    /// Whether the real observer is installed.
    pub fn is_set(&self) -> bool {
        self.inner.get().is_some()
    }
}

impl WorkloadObserver for LateObserver {
    fn running(&self, workload_id: &str, lease_id: u64, container_id: &str) {
        if let Some(inner) = self.inner.get() {
            inner.running(workload_id, lease_id, container_id);
        }
    }

    fn ended(&self, workload_id: &str) {
        if let Some(inner) = self.inner.get() {
            inner.ended(workload_id);
        }
    }
}

/// The observer that starts a lease's log session for each container, over the given sources. The
/// pipeline limit is the executor's own (MAX_PIPELINES), so a lease never starts more than the process
/// may run. The pipeline's queue and batch sizes are the starter's defaults for one stream.
pub fn build_observer(
    sources: Arc<dyn LogSources>,
    docker: Docker,
    signer: Arc<CompositeKeyPair>,
    ed25519_seed: [u8; 32],
    agent: [u8; 32],
    base_dir: PathBuf,
    runtime: tokio::runtime::Handle,
) -> LogObserver {
    let starter = LogStarter::new(
        sources,
        docker,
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

/// Whether the switch variable is on in this process's environment.
pub fn enabled_from_env() -> bool {
    switch_on(std::env::var(SWITCH_VAR).ok().as_deref())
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
        };
        let error = check_at_start(&inputs).unwrap_err();
        assert!(error.contains("a chain source"));
        assert!(error.contains("storage mailbox"));
        assert!(error.contains("base folder"));
    }
}
