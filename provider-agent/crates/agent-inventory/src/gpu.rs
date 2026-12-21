//! ADR-054 §3.1 (slice 1): local GPU inventory, fail closed.
//!
//! The Agent reports only GPUs it positively enumerated. "No GPU found" and
//! "discovery failed" both produce an empty inventory; a discovery error is
//! kept as a message for logs and state, never turned into a guessed device.
//! Malformed probe output rejects the whole listing rather than keeping the
//! lines that parsed, so a partial read cannot under-report silently either.
//!
//! The probe is behind [`GpuProbe`] so the parsing and fail-closed logic is
//! unit-testable without a GPU. The production probe shells out to
//! `nvidia-smi`; ADR-054 Open question 5 (the discovery API) is not decided
//! by this slice, so that choice is provisional and must be confirmed.

use std::process::Command;
use thiserror::Error;

/// One device as the Agent enumerated it. `device_ref` is the Agent-local
/// index (ADR-054 §3.2, §9): no PCI bus address or vendor UUID is kept here
/// or sent on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuDevice {
    pub model: String,
    pub vram_total_mb: i64,
    pub device_ref: String,
}

/// Result of one discovery pass. `devices.len()` is the authoritative count.
/// When `error` is set, `devices` is empty by construction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuInventory {
    pub devices: Vec<GpuDevice>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum GpuProbeError {
    #[error("GPU probe command could not run: {0}")]
    CommandUnavailable(String),
    #[error("GPU probe exited with failure: {0}")]
    CommandFailed(String),
    #[error("GPU probe output malformed: {0}")]
    Malformed(String),
}

/// Abstracts the device listing so the fail-closed rules are testable.
pub trait GpuProbe: Send + Sync {
    fn list_devices(&self) -> Result<Vec<GpuDevice>, GpuProbeError>;
}

/// Production probe: `nvidia-smi` in CSV mode, one row per device.
pub struct NvidiaSmiProbe;

const NVIDIA_SMI_ARGS: [&str; 2] = [
    "--query-gpu=index,name,memory.total",
    "--format=csv,noheader,nounits",
];

impl GpuProbe for NvidiaSmiProbe {
    fn list_devices(&self) -> Result<Vec<GpuDevice>, GpuProbeError> {
        let output = Command::new("nvidia-smi")
            .args(NVIDIA_SMI_ARGS)
            .output()
            .map_err(|error| GpuProbeError::CommandUnavailable(error.to_string()))?;
        if !output.status.success() {
            return Err(GpuProbeError::CommandFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|error| GpuProbeError::Malformed(error.to_string()))?;
        parse_nvidia_smi_csv(&stdout)
    }
}

/// Parses `index,name,memory.total` rows (units MiB, `nounits`). Any row that
/// does not match exactly, an empty name, a non-positive memory value, or a
/// repeated index rejects the whole output.
pub fn parse_nvidia_smi_csv(text: &str) -> Result<Vec<GpuDevice>, GpuProbeError> {
    let mut devices = Vec::new();
    let mut seen_refs = std::collections::BTreeSet::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        if fields.len() != 3 {
            return Err(GpuProbeError::Malformed(format!(
                "row has {} fields: {line}",
                fields.len()
            )));
        }
        let index = fields[0];
        if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
            return Err(GpuProbeError::Malformed(format!("bad index: {index}")));
        }
        let model = fields[1];
        if model.is_empty() {
            return Err(GpuProbeError::Malformed("empty device name".to_string()));
        }
        let vram_total_mb: i64 = fields[2]
            .parse()
            .map_err(|_| GpuProbeError::Malformed(format!("bad memory value: {}", fields[2])))?;
        if vram_total_mb <= 0 {
            return Err(GpuProbeError::Malformed(format!(
                "non-positive memory: {vram_total_mb}"
            )));
        }
        if !seen_refs.insert(index.to_string()) {
            return Err(GpuProbeError::Malformed(format!("duplicate index {index}")));
        }
        devices.push(GpuDevice {
            model: model.to_string(),
            vram_total_mb,
            device_ref: index.to_string(),
        });
    }
    Ok(devices)
}

/// Runs the probe and applies the fail-closed rule: any error becomes an
/// empty inventory with the error recorded.
pub fn gpu_inventory(probe: &dyn GpuProbe) -> GpuInventory {
    match probe.list_devices() {
        Ok(devices) => GpuInventory {
            devices,
            error: None,
        },
        Err(error) => GpuInventory {
            devices: Vec::new(),
            error: Some(error.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeProbe(Result<Vec<GpuDevice>, GpuProbeError>);

    impl GpuProbe for FakeProbe {
        fn list_devices(&self) -> Result<Vec<GpuDevice>, GpuProbeError> {
            self.0.clone()
        }
    }

    #[test]
    fn zero_gpus_reports_empty_without_error() {
        let inventory = gpu_inventory(&FakeProbe(Ok(Vec::new())));
        assert!(inventory.devices.is_empty());
        assert!(inventory.error.is_none());
    }

    #[test]
    fn discovery_error_is_zero_devices_with_error() {
        let inventory = gpu_inventory(&FakeProbe(Err(GpuProbeError::CommandUnavailable(
            "not found".into(),
        ))));
        assert!(inventory.devices.is_empty());
        assert!(inventory.error.is_some());
    }

    #[test]
    fn parses_n_devices_exactly() {
        let text = "0, NVIDIA A100-SXM4-80GB, 81920\n1, NVIDIA A100-SXM4-80GB, 81920\n";
        let devices = parse_nvidia_smi_csv(text).expect("parse");
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[1].device_ref, "1");
        assert_eq!(devices[1].vram_total_mb, 81920);
        assert_eq!(devices[1].model, "NVIDIA A100-SXM4-80GB");
    }

    #[test]
    fn empty_output_is_zero_devices() {
        assert_eq!(parse_nvidia_smi_csv("\n").expect("parse"), Vec::new());
    }

    #[test]
    fn malformed_row_rejects_whole_listing() {
        let text = "0, NVIDIA T4, 15360\n1, NVIDIA T4\n";
        assert!(matches!(
            parse_nvidia_smi_csv(text),
            Err(GpuProbeError::Malformed(_))
        ));
    }

    #[test]
    fn non_numeric_memory_rejected() {
        assert!(parse_nvidia_smi_csv("0, NVIDIA T4, [N/A]\n").is_err());
    }

    #[test]
    fn duplicate_index_rejected() {
        assert!(parse_nvidia_smi_csv("0, NVIDIA T4, 15360\n0, NVIDIA T4, 15360\n").is_err());
    }

    #[test]
    fn non_positive_memory_rejected() {
        assert!(parse_nvidia_smi_csv("0, NVIDIA T4, 0\n").is_err());
    }
}
