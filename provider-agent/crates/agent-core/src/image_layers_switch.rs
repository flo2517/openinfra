//! ADR-077 switch: image layers on or off. Off by default, and with it off the Agent
//! behaves exactly as before. On requires, at start-up, pull mode, a loopback mirror, a
//! configured layer source and a disk limit for stored layers; any missing one is a
//! refusal to start with the reason.

use crate::lease_mirror::listener_config;

/// What the start-up reads from the environment and the config.
#[derive(Debug, Clone, Copy)]
pub struct SwitchInputs<'a> {
    pub enabled: bool,
    pub pull_mode: bool,
    pub bind: &'a str,
    /// True only once a layer source is configured: the source directory key
    /// (`OPENINFRA_AGENT_IMAGE_LAYERS_SOURCE_DIR`), checked to be a real directory at start-up.
    /// Decentralized storage, read with the tenant's grant, is the real source and is not wired yet.
    pub source_configured: bool,
    pub disk_limit_bytes: Option<u64>,
}

/// The settings of an image-layers Agent that started with the switch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageLayersSettings {
    pub disk_limit_bytes: u64,
}

/// `Ok(None)` when the switch is off (no other input is read). `Ok(Some(_))` when it is on
/// and every requirement holds. `Err(reason)` is a refusal to start.
pub fn check_switch(inputs: SwitchInputs<'_>) -> Result<Option<ImageLayersSettings>, String> {
    if !inputs.enabled {
        return Ok(None);
    }
    if !inputs.pull_mode {
        return Err("image layers need chain.chain_mode = pull; the switch is on in a mode that cannot admit them".into());
    }
    listener_config(true, inputs.bind)
        .map_err(|error| format!("image layers need a loopback mirror: {error:?}"))?;
    if !inputs.source_configured {
        return Err("image layers are on but no layer source is configured; the tenant storage read grant is not accepted yet".into());
    }
    match inputs.disk_limit_bytes {
        Some(limit) if limit > 0 => Ok(Some(ImageLayersSettings {
            disk_limit_bytes: limit,
        })),
        _ => Err("image layers need a disk limit for stored layers (OPENINFRA_AGENT_IMAGE_LAYERS_DISK_LIMIT_BYTES > 0)".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> SwitchInputs<'static> {
        SwitchInputs {
            enabled: true,
            pull_mode: true,
            bind: "127.0.0.1:5055",
            source_configured: true,
            disk_limit_bytes: Some(1 << 30),
        }
    }

    #[test]
    fn off_reads_nothing_and_refuses_nothing() {
        let off = SwitchInputs {
            enabled: false,
            pull_mode: false,
            bind: "0.0.0.0:1",
            source_configured: false,
            disk_limit_bytes: None,
        };
        assert_eq!(check_switch(off), Ok(None));
    }

    #[test]
    fn on_with_every_requirement_starts() {
        assert_eq!(
            check_switch(on()),
            Ok(Some(ImageLayersSettings {
                disk_limit_bytes: 1 << 30
            }))
        );
    }

    #[test]
    fn on_refuses_each_missing_requirement() {
        assert!(check_switch(SwitchInputs {
            pull_mode: false,
            ..on()
        })
        .is_err());
        assert!(check_switch(SwitchInputs {
            bind: "0.0.0.0:5055",
            ..on()
        })
        .is_err());
        assert!(check_switch(SwitchInputs {
            source_configured: false,
            ..on()
        })
        .is_err());
        assert!(check_switch(SwitchInputs {
            disk_limit_bytes: None,
            ..on()
        })
        .is_err());
        assert!(check_switch(SwitchInputs {
            disk_limit_bytes: Some(0),
            ..on()
        })
        .is_err());
    }
}
