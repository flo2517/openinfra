//! ADR-054 Open question 1: the named GPU classes an offer may declare.
//!
//! The owner chose a short list of named models (2026-12-21), extended as
//! providers bring other cards. A class is what a tenant asks for and a price
//! is set on, so a device is classified only when its name matches exactly and
//! its memory fits. Anything else has no class and is not offered (fail
//! closed). The model names are those `nvidia-smi` is expected to print; they
//! have not been checked on hardware.

use crate::gpu::GpuDevice;

/// Most GPUs one offer may declare (ADR-054 §3.4).
pub const MAX_GPUS_PER_OFFER: usize = 16;

/// `(class id, accepted model names, minimum memory in MiB)`.
const CLASSES: &[(&str, &[&str], i64)] = &[
    ("nvidia-t4", &["Tesla T4"], 14_000),
    ("nvidia-rtx-4090", &["NVIDIA GeForce RTX 4090"], 23_000),
    (
        "nvidia-a100-80g",
        &["NVIDIA A100-SXM4-80GB", "NVIDIA A100 80GB PCIe"],
        79_000,
    ),
    (
        "nvidia-h100-80g",
        &["NVIDIA H100 80GB HBM3", "NVIDIA H100 PCIe"],
        79_000,
    ),
];

/// The class of one device, or `None` when it is not on the list.
pub fn gpu_class(device: &GpuDevice) -> Option<&'static str> {
    CLASSES
        .iter()
        .find(|(_, names, min_vram_mb)| {
            names.contains(&device.model.as_str()) && device.vram_total_mb >= *min_vram_mb
        })
        .map(|(class, _, _)| *class)
}

/// What a host may declare: a count and one class. An offer has a single class,
/// so a host with no GPU, an unlisted model, mixed classes or more than
/// [`MAX_GPUS_PER_OFFER`] devices declares none.
pub fn offered_gpus(devices: &[GpuDevice]) -> Option<(u8, &'static str)> {
    if devices.len() > MAX_GPUS_PER_OFFER {
        return None;
    }
    let class = gpu_class(devices.first()?)?;
    if devices.iter().any(|d| gpu_class(d) != Some(class)) {
        return None;
    }
    Some((u8::try_from(devices.len()).ok()?, class))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(model: &str, vram_total_mb: i64) -> GpuDevice {
        GpuDevice {
            model: model.to_string(),
            vram_total_mb,
            device_ref: "0".to_string(),
        }
    }

    #[test]
    fn listed_models_get_their_class() {
        assert_eq!(gpu_class(&device("Tesla T4", 15_360)), Some("nvidia-t4"));
        assert_eq!(
            gpu_class(&device("NVIDIA A100-SXM4-80GB", 81_920)),
            Some("nvidia-a100-80g")
        );
    }

    #[test]
    fn unlisted_or_undersized_devices_have_no_class() {
        assert_eq!(gpu_class(&device("NVIDIA A100-SXM4-40GB", 40_960)), None);
        assert_eq!(gpu_class(&device("NVIDIA A100 80GB PCIe", 40_960)), None);
        assert_eq!(gpu_class(&device("tesla t4", 15_360)), None);
    }

    #[test]
    fn a_uniform_host_declares_count_and_class() {
        let devices = vec![device("Tesla T4", 15_360); 2];
        assert_eq!(offered_gpus(&devices), Some((2, "nvidia-t4")));
    }

    #[test]
    fn empty_mixed_or_oversized_hosts_declare_nothing() {
        assert_eq!(offered_gpus(&[]), None);
        let mixed = vec![
            device("Tesla T4", 15_360),
            device("NVIDIA GeForce RTX 4090", 24_564),
        ];
        assert_eq!(offered_gpus(&mixed), None);
        let too_many = vec![device("Tesla T4", 15_360); MAX_GPUS_PER_OFFER + 1];
        assert_eq!(offered_gpus(&too_many), None);
    }
}
