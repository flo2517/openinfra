//! ADR-054 §4 (slice 3, part 1): Agent-local exclusive GPU assignment.
//!
//! One device is assigned to at most one workload at a time. The Agent picks
//! the devices; a lease can only name a count. This module is the pure
//! decision logic: it does not touch Docker, so the Docker passthrough (§5)
//! can be added separately.
//!
//! Fail closed: a lease that asks for more devices than are free is refused,
//! and nothing is partially assigned. Re-assigning a workload that already
//! holds devices returns the same devices, so a lease re-dispatch is
//! idempotent.

use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GpuAssignmentError {
    #[error("requested {requested} GPU(s) but only {free} free")]
    Overcommit { requested: usize, free: usize },
    #[error("unknown device ref {0}")]
    UnknownDevice(String),
}

/// Holds the Agent's view of its devices and which workload owns each one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuAssignments {
    devices: BTreeSet<String>,
    by_workload: BTreeMap<String, BTreeSet<String>>,
}

impl GpuAssignments {
    /// `device_refs` are the Agent-local refs from the inventory (ADR-054 §3.1).
    pub fn new<I: IntoIterator<Item = String>>(device_refs: I) -> Self {
        Self {
            devices: device_refs.into_iter().collect(),
            by_workload: BTreeMap::new(),
        }
    }

    pub fn free_count(&self) -> usize {
        self.devices.len() - self.assigned_devices().len()
    }

    fn assigned_devices(&self) -> BTreeSet<&String> {
        self.by_workload.values().flatten().collect()
    }

    /// Assigns `count` free devices to `workload_id`, lowest refs first.
    /// Returns the devices the workload holds afterwards.
    pub fn assign(
        &mut self,
        workload_id: &str,
        count: usize,
    ) -> Result<Vec<String>, GpuAssignmentError> {
        if let Some(existing) = self.by_workload.get(workload_id) {
            if existing.len() == count {
                return Ok(existing.iter().cloned().collect());
            }
        }
        // A changed count releases the old devices first, so the request is
        // judged against what is actually free for this workload.
        let previously_held = self.by_workload.remove(workload_id).unwrap_or_default();
        let free: Vec<String> = self
            .devices
            .iter()
            .filter(|device| !self.assigned_devices().contains(device))
            .cloned()
            .collect();
        if free.len() < count {
            if !previously_held.is_empty() {
                self.by_workload
                    .insert(workload_id.to_string(), previously_held);
            }
            return Err(GpuAssignmentError::Overcommit {
                requested: count,
                free: free.len(),
            });
        }
        let chosen: BTreeSet<String> = free.into_iter().take(count).collect();
        let result: Vec<String> = chosen.iter().cloned().collect();
        if !chosen.is_empty() {
            self.by_workload.insert(workload_id.to_string(), chosen);
        }
        Ok(result)
    }

    /// Releases a workload's devices. Only call once the container is
    /// confirmed gone (ADR-054 §4, persistent mapping).
    pub fn release(&mut self, workload_id: &str) -> Vec<String> {
        self.by_workload
            .remove(workload_id)
            .map(|set| set.into_iter().collect())
            .unwrap_or_default()
    }

    pub fn devices_for(&self, workload_id: &str) -> Vec<String> {
        self.by_workload
            .get(workload_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Restores a persisted mapping after restart. Rejects refs the Agent
    /// does not currently enumerate, and any device claimed twice.
    pub fn restore(
        &mut self,
        workload_id: &str,
        refs: &[String],
    ) -> Result<(), GpuAssignmentError> {
        for device in refs {
            if !self.devices.contains(device) {
                return Err(GpuAssignmentError::UnknownDevice(device.clone()));
            }
            if self.assigned_devices().contains(device) {
                return Err(GpuAssignmentError::Overcommit {
                    requested: 1,
                    free: 0,
                });
            }
        }
        if !refs.is_empty() {
            self.by_workload
                .insert(workload_id.to_string(), refs.iter().cloned().collect());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(n: usize) -> GpuAssignments {
        GpuAssignments::new((0..n).map(|i| i.to_string()))
    }

    #[test]
    fn one_gpu_on_one_free_device_is_assigned_exactly_that_device() {
        let mut gpus = pool(1);
        assert_eq!(gpus.assign("w1", 1).expect("assign"), vec!["0".to_string()]);
        assert_eq!(gpus.free_count(), 0);
    }

    #[test]
    fn lease_larger_than_free_is_refused_without_partial_assignment() {
        let mut gpus = pool(2);
        let error = gpus.assign("w1", 3).expect_err("overcommit");
        assert_eq!(
            error,
            GpuAssignmentError::Overcommit {
                requested: 3,
                free: 2
            }
        );
        assert_eq!(gpus.free_count(), 2);
        assert!(gpus.devices_for("w1").is_empty());
    }

    #[test]
    fn second_lease_for_taken_device_is_refused() {
        let mut gpus = pool(1);
        gpus.assign("w1", 1).expect("first");
        assert!(gpus.assign("w2", 1).is_err());
        assert_eq!(gpus.devices_for("w1"), vec!["0".to_string()]);
    }

    #[test]
    fn redispatch_of_same_workload_is_idempotent() {
        let mut gpus = pool(2);
        let first = gpus.assign("w1", 1).expect("first");
        let again = gpus.assign("w1", 1).expect("again");
        assert_eq!(first, again);
        assert_eq!(gpus.free_count(), 1);
    }

    #[test]
    fn release_frees_devices_for_another_workload() {
        let mut gpus = pool(1);
        gpus.assign("w1", 1).expect("first");
        assert_eq!(gpus.release("w1"), vec!["0".to_string()]);
        assert_eq!(gpus.assign("w2", 1).expect("second"), vec!["0".to_string()]);
    }

    #[test]
    fn restore_keeps_device_assigned_across_restart() {
        let mut gpus = pool(2);
        gpus.restore("w1", &["1".to_string()]).expect("restore");
        assert!(gpus.assign("w2", 2).is_err());
        assert_eq!(
            gpus.assign("w2", 1).expect("one free"),
            vec!["0".to_string()]
        );
    }

    #[test]
    fn restore_rejects_unknown_or_double_claimed_device() {
        let mut gpus = pool(1);
        assert!(gpus.restore("w1", &["9".to_string()]).is_err());
        gpus.restore("w1", &["0".to_string()]).expect("restore");
        assert!(gpus.restore("w2", &["0".to_string()]).is_err());
    }
}
