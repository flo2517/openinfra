//! The tenant log switch (ADR-053 OW1b). Off by default: with the switch off the Agent's deploy path is
//! exactly what it was. With it on, every setting the log path needs must be present at start, or the
//! Agent refuses to start with the list of what is missing. A log fault never stops or delays a container.

// Wired into the Agent's start path in a later change of this work; until then nothing calls it.
#![allow(dead_code)]

/// The environment variable that turns tenant log capture on.
pub const SWITCH_VAR: &str = "OPENINFRA_TENANT_LOGS_ENABLED";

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

    fn full() -> LogInputs {
        LogInputs {
            enabled: true,
            chain_source: true,
            storage_mailboxes: 2,
            base_dir: Some(std::path::PathBuf::from("/var/lib/openinfra")),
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
        };
        let error = check_at_start(&inputs).unwrap_err();
        assert!(error.contains("a chain source"));
        assert!(error.contains("storage mailbox"));
        assert!(error.contains("base folder"));
    }
}
