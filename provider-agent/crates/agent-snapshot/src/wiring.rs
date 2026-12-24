//! The start check of the snapshot loop (ADR-057 Amendment 8). The loop is off unless
//! `OPENINFRA_AGENT_SNAPSHOTS_ENABLED` is set. When it is set and something the loop needs is
//! missing, the Agent refuses to start, and the error names every missing piece. Nothing starts
//! partway: the check runs before any pass, any spool write or any send.

use crate::run::ENABLED_ENV;

/// Whether the manifest encoding is accepted. ADR-057 §D leaves the manifest's bytes open until the
/// protobuf surface is accepted (ADR-055 G8). A pass has no manifest to return until then, so the
/// loop cannot run with the setting on.
pub const MANIFEST_ENCODING_ACCEPTED: bool = false;

/// What the Agent has at start for the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Needs {
    /// A chain source: leases, their locators and the finalized head come from it.
    pub chain_verifier: bool,
}

/// Refuses the start when the loop is on and a piece it needs is missing. `Ok` when the loop is off.
pub fn preflight(enabled: bool, needs: Needs) -> Result<(), String> {
    preflight_with(enabled, needs, MANIFEST_ENCODING_ACCEPTED)
}

fn preflight_with(enabled: bool, needs: Needs, manifest_accepted: bool) -> Result<(), String> {
    if !enabled {
        return Ok(());
    }
    let mut missing = Vec::new();
    if !needs.chain_verifier {
        missing.push("a chain source (set chain_mode to verify or pull)");
    }
    if !manifest_accepted {
        missing.push("an accepted manifest encoding (ADR-057 §D waits for ADR-055 G8)");
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{ENABLED_ENV} is set, but the snapshot loop cannot start; missing: {}",
            missing.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTHING: Needs = Needs {
        chain_verifier: false,
    };
    const CHAIN: Needs = Needs {
        chain_verifier: true,
    };

    #[test]
    fn a_loop_that_is_off_starts_whatever_is_missing() {
        assert!(preflight(false, NOTHING).is_ok());
        assert!(preflight_with(false, NOTHING, false).is_ok());
    }

    #[test]
    fn an_enabled_loop_names_every_missing_piece() {
        let error = preflight_with(true, NOTHING, false).unwrap_err();
        assert!(error.contains(ENABLED_ENV), "{error}");
        assert!(error.contains("chain_mode"), "{error}");
        assert!(error.contains("manifest encoding"), "{error}");
    }

    #[test]
    fn an_enabled_loop_with_a_chain_still_needs_the_manifest_encoding() {
        let error = preflight_with(true, CHAIN, false).unwrap_err();
        assert!(!error.contains("chain_mode"), "{error}");
        assert!(error.contains("manifest encoding"), "{error}");
    }

    #[test]
    fn an_enabled_loop_starts_once_everything_it_needs_is_there() {
        assert!(preflight_with(true, CHAIN, true).is_ok());
    }

    #[test]
    fn the_manifest_encoding_is_not_accepted_yet() {
        // Until ADR-055 G8 is accepted, turning the loop on must refuse at start.
        assert!(preflight(true, CHAIN).is_err());
    }
}
