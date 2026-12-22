use anyhow::Result;
use std::path::{Path, PathBuf};
use sysinfo::{Disks, System};
use thiserror::Error;

pub mod gpu;
pub mod gpu_class;
pub mod kvm;
pub use gpu::{gpu_inventory, GpuDevice, GpuInventory, GpuProbe, NvidiaSmiProbe};
pub use gpu_class::{gpu_class, offered_gpus, MAX_GPUS_PER_OFFER};
pub use kvm::{virtualization_capable, KvmProbe, KvmProbeError, SystemKvmProbe};

pub struct InventoryManager;

impl Default for InventoryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl InventoryManager {
    pub fn new() -> Self {
        Self
    }

    /// storage_path identifies which filesystem's capacity to report as
    /// this provider's storage total/available -- the disk that path
    /// resolves onto (the mount point with the longest matching prefix,
    /// the same resolution `df <path>` uses), not a sum across every
    /// disk sysinfo can see (which would double-count tmpfs/boot/other
    /// unrelated mounts and wildly overstate real capacity).
    ///
    /// Issue #317: a relative `storage_path` (the `agent-cli init`
    /// default, `.openinfra-state`, is relative) used to match no mount
    /// point -- `disk_for_path`'s `starts_with` comparison can never
    /// match a relative path against an absolute mount point -- and the
    /// `unwrap_or((0, 0))` fallback then reported a silent `0 GB`. That
    /// zero was announced as the provider's real capacity (join and
    /// every heartbeat) and reverted on-chain as `InvalidResources` on
    /// every tick. The path is now resolved to an absolute, canonical
    /// location first ([`resolve_storage_path`]), and a path that still
    /// matches no mount point fails with
    /// [`InventoryError::NoMountForStatePath`] -- inventory never
    /// reports a guessed 0.
    ///
    /// Known limitation: this assumes Docker's storage driver writes onto
    /// whichever filesystem storage_path lives on. A provider with a
    /// separate data volume for /var/lib/docker that differs from
    /// storage_path will get an inaccurate figure -- tracked as a known
    /// gap (issue #30 discussion), not solved here.
    pub fn get_inventory(&self, storage_path: &Path) -> Result<SystemResources> {
        let resolved = resolve_storage_path(storage_path)?;

        let mut sys = System::new_all();
        sys.refresh_all();

        let cpu_cores = sys.cpus().len() as f32;
        let total_memory = sys.total_memory() / 1024 / 1024; // MB
        let available_memory = sys.available_memory() / 1024 / 1024; // MB

        let disks = Disks::new_with_refreshed_list();
        let disk_facts: Vec<DiskCapacity> = disks
            .list()
            .iter()
            .map(|disk| DiskCapacity {
                mount_point: disk.mount_point().to_path_buf(),
                total_space: disk.total_space(),
                available_space: disk.available_space(),
            })
            .collect();
        let (total_storage_gb, available_storage_gb) =
            storage_capacity_for(&disk_facts, &resolved)?;

        Ok(SystemResources {
            cpu_cores,
            total_memory_mb: total_memory as i64,
            available_memory_mb: available_memory as i64,
            total_storage_gb,
            available_storage_gb,
            // ADR-033 §7: real KVM_GET_API_VERSION ioctl probe, not just
            // a /dev/kvm existence check -- see kvm.rs's module doc
            // comment for the fail-closed contract this relies on.
            virtualization_capable: virtualization_capable(&SystemKvmProbe),
            gpu: gpu_inventory(&NvidiaSmiProbe),
        })
    }
}

/// The named failures of [`InventoryManager::get_inventory`] (issue
/// #317). Both are loud by design: before this fix, either condition
/// collapsed to a silent `(0, 0)` storage figure, which the announce
/// path (join / every heartbeat) then reported as the provider's real
/// capacity -- and the runtime reverted as `InvalidResources`.
#[derive(Debug, Error)]
pub enum InventoryError {
    /// The configured state path could not be turned into an absolute
    /// location on this host at all (in practice: the process's working
    /// directory no longer exists, so a relative state path has nothing
    /// to resolve against).
    #[error("state path `{path}` cannot be resolved to an absolute location on this host ({reason}): inventory is impossible -- never report a guessed storage figure for a path that cannot be located (issue #317)")]
    StatePathUnresolvable { path: String, reason: String },
    /// The resolved absolute path lies on no filesystem this host
    /// reports -- the mount-point lookup matched nothing.
    #[error("state path `{path}` lies on no filesystem this host reports (matched no mount point): inventory is impossible -- the silent 0 GB this replaces was announced as real capacity and reverted on-chain as InvalidResources (issue #317)")]
    NoMountForStatePath { path: String },
}

/// Resolves the configured state path to an absolute, canonical
/// location (issue #317): a relative path is joined onto the working
/// directory first, then the result is canonicalized so symlinked
/// prefixes resolve to the real paths the kernel's mount table reports.
///
/// Behaviour when the path does not exist YET -- the documented
/// contract, chosen to match what the code already expects: it is
/// neither an error nor created here. The closest existing ancestor is
/// canonicalized and the missing tail re-attached verbatim, because
/// `LocalState::open` (sled) creates the state directory on first open,
/// and `agent-cli join` runs inventory BEFORE that first open. Failing
/// there would refuse a healthy fresh Agent; creating the directory in
/// a read-only inventory probe would mutate the host as a side effect.
fn resolve_storage_path(storage_path: &Path) -> Result<PathBuf, InventoryError> {
    let cwd = std::env::current_dir().map_err(|source| InventoryError::StatePathUnresolvable {
        path: storage_path.display().to_string(),
        reason: format!(
            "the working directory could not be determined ({source}), so a \
                 relative state path has nothing to resolve against"
        ),
    })?;
    resolve_storage_path_against(storage_path, &cwd)
}

/// [`resolve_storage_path`]'s injectable-cwd core: the same contract,
/// with the working directory supplied by the caller so the resolution
/// logic is unit-testable without touching the process's real cwd.
fn resolve_storage_path_against(
    storage_path: &Path,
    cwd: &Path,
) -> Result<PathBuf, InventoryError> {
    let absolute = if storage_path.is_absolute() {
        storage_path.to_path_buf()
    } else {
        cwd.join(storage_path)
    };
    let absolute = absolute.as_path();

    // Fast path: the whole path exists -- canonicalize it outright.
    if let Ok(canonical) = absolute.canonicalize() {
        return Ok(canonical);
    }

    // The path (or an ancestor) does not exist yet: walk up to the
    // closest existing ancestor, canonicalize that, and re-attach the
    // missing tail. A path ending in `..` contributes no tail component
    // (POSIX: `..` never names a directory entry to re-attach).
    let mut missing_tail: Vec<PathBuf> = Vec::new();
    let mut candidate = absolute;
    loop {
        match candidate.parent() {
            Some(parent) => {
                if let Some(name) = candidate.file_name() {
                    missing_tail.push(PathBuf::from(name));
                }
                candidate = parent;
            }
            None => {
                // Unreachable in practice -- every walk terminates at
                // `/`, which exists on every host this Agent can run
                // on -- but a silent "keep going anyway" is exactly the
                // failure mode issue #317 is about.
                return Err(InventoryError::StatePathUnresolvable {
                    path: storage_path.display().to_string(),
                    reason: format!(
                        "no existing ancestor directory found walking up from `{}`",
                        absolute.display()
                    ),
                });
            }
        }
        if let Ok(canonical) = candidate.canonicalize() {
            let mut resolved = canonical;
            for name in missing_tail.iter().rev() {
                resolved.push(name);
            }
            return Ok(resolved);
        }
    }
}

/// The three facts mount matching needs from a disk: where it is
/// mounted and its total/available capacity in bytes. Production builds
/// these from sysinfo's live disk list; tests build synthetic ones.
/// (sysinfo 0.30's `Disk` has no public constructor, and on any real
/// host `/` matches every absolute path -- without this seam the
/// no-match error branch, the one issue #317 is about, could not be
/// tested deterministically.)
struct DiskCapacity {
    mount_point: PathBuf,
    total_space: u64,
    available_space: u64,
}

/// Finds the disk whose mount point is the longest prefix of path --
/// sysinfo lists disks in no particular order and nested mounts are
/// common (e.g. "/" and "/var/lib/docker" both present), so the longest
/// match is the most specific, correct answer -- and reports that
/// disk's capacity in GB.
///
/// A path matching NO mount point is [`InventoryError::NoMountForStatePath`],
/// never a silent `(0, 0)` (issue #317).
fn storage_capacity_for(disks: &[DiskCapacity], path: &Path) -> Result<(i64, i64), InventoryError> {
    let disk = disks
        .iter()
        .filter(|disk| path.starts_with(&disk.mount_point))
        .max_by_key(|disk| disk.mount_point.as_os_str().len())
        .ok_or_else(|| InventoryError::NoMountForStatePath {
            path: path.display().to_string(),
        })?;
    Ok((
        (disk.total_space / 1_000_000_000) as i64,
        (disk.available_space / 1_000_000_000) as i64,
    ))
}

pub struct SystemResources {
    pub cpu_cores: f32,
    pub total_memory_mb: i64,
    pub available_memory_mb: i64,
    pub total_storage_gb: i64,
    pub available_storage_gb: i64,
    /// ADR-033 §7: whether this host passed the fail-closed
    /// `KVM_GET_API_VERSION` probe (see `kvm.rs`). `false` is the safe
    /// default for anything that can't prove otherwise -- no VM workload
    /// may ever be offered/accepted on a provider reporting `false` here.
    pub virtualization_capable: bool,
    /// ADR-054 §3.1: GPUs positively enumerated on this host. Empty on both
    /// "no GPU" and "discovery failed"; `gpu.error` says which was logged.
    pub gpu: GpuInventory,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn inventory_reports_consistent_memory() {
        let resources = InventoryManager::new()
            .get_inventory(Path::new("/"))
            .expect("inventory");

        assert!(resources.cpu_cores >= 0.0);
        assert!(resources.available_memory_mb <= resources.total_memory_mb);
    }

    #[test]
    fn inventory_reports_nonnegative_storage_for_the_root_filesystem() {
        let resources = InventoryManager::new()
            .get_inventory(Path::new("/"))
            .expect("inventory");

        // Every CI/dev sandbox has a root filesystem sysinfo can see; a
        // total of 0 here would mean the mount lookup silently failed to
        // match anything, which previously happened for the whole
        // capability (it was never reported at all -- see #30). Since
        // issue #317's fix a failed match is an error, not a 0, so this
        // also guards the nominal absolute path against a regression.
        assert!(
            resources.total_storage_gb > 0,
            "expected a nonzero root filesystem size"
        );
        assert!(resources.available_storage_gb <= resources.total_storage_gb);
    }

    #[test]
    fn a_relative_state_path_reports_the_same_storage_as_its_absolute_equivalent() {
        // Issue #317's regression test. The old code matched the relative
        // path against absolute mount points, matched nothing, and
        // `unwrap_or((0, 0))` reported a silent 0 GB -- announced as the
        // provider's real capacity and reverted on-chain as
        // InvalidResources (the #281 fresh-stack runs hit exactly this
        // with the `.openinfra-state` init default). The relative path
        // now resolves against the working directory first, so both
        // forms must report the same -- real, nonzero -- figure. The
        // path deliberately does not exist: resolution must not require
        // existence (see
        // a_state_path_that_does_not_exist_yet_resolves_... below).
        let cwd = std::env::current_dir().expect("cwd");
        let relative = Path::new("relative/path/matches/no/mount");
        let absolute = cwd.join(relative);

        let from_relative = InventoryManager::new()
            .get_inventory(relative)
            .expect("inventory for a relative state path");
        let from_absolute = InventoryManager::new()
            .get_inventory(&absolute)
            .expect("inventory for the absolute equivalent");

        assert_eq!(
            from_relative.total_storage_gb, from_absolute.total_storage_gb,
            "a relative state path must report the same storage as its absolute equivalent"
        );
        assert_eq!(
            from_relative.available_storage_gb,
            from_absolute.available_storage_gb
        );
        assert!(from_relative.total_storage_gb > 0);
    }

    #[test]
    fn a_state_path_that_does_not_exist_yet_resolves_against_its_closest_existing_ancestor() {
        // The documented not-yet-created contract (issue #317): the
        // missing tail is preserved, the result stays absolute, and
        // inventory does NOT create the directory -- LocalState::open
        // (sled) owns creation, on first open.
        let cwd = std::env::current_dir().expect("cwd");
        let resolved = resolve_storage_path_against(Path::new("brand-new/state-dir"), &cwd)
            .expect("resolution of a not-yet-created state path");

        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("brand-new/state-dir"));
        assert!(
            !resolved.exists(),
            "inventory must not create the state directory as a side effect"
        );
    }

    #[test]
    fn an_existing_path_is_resolved_to_its_canonical_absolute_form() {
        // "." resolves through the cwd to the canonical working
        // directory -- the same form an absolute config value would
        // canonicalize to.
        let cwd = std::env::current_dir().expect("cwd");
        let resolved = resolve_storage_path_against(Path::new("."), &cwd).expect("resolution");

        assert_eq!(resolved, cwd.canonicalize().expect("canonical cwd"));
        assert!(resolved.is_absolute());
    }

    #[test]
    fn an_unmatched_mount_point_is_a_loud_named_error_never_a_silent_zero() {
        // Issue #317's core failure test, on synthetic disks -- the only
        // deterministic way to reach the no-match branch (on a real host
        // "/" matches every absolute path). The old code returned
        // `unwrap_or((0, 0))` here and announced 0 GB as real capacity;
        // the named error must propagate to the caller instead.
        let disks = vec![DiskCapacity {
            mount_point: PathBuf::from("/somewhere/else"),
            total_space: 100 * 1_000_000_000,
            available_space: 50 * 1_000_000_000,
        }];

        let error = storage_capacity_for(&disks, Path::new("/var/lib/openinfra-state"))
            .expect_err("no mount point matches");
        assert!(
            matches!(error, InventoryError::NoMountForStatePath { .. }),
            "expected NoMountForStatePath, got {error:?}"
        );

        // An empty disk list fails the same loud way.
        let error = storage_capacity_for(&[], Path::new("/")).expect_err("no disks at all");
        assert!(matches!(error, InventoryError::NoMountForStatePath { .. }));
    }

    #[test]
    fn the_longest_matching_mount_point_wins_and_reports_its_real_capacity() {
        // A valid path on a nested mount reports THAT mount's GB -- not
        // the root's, not 0 -- and a path only on the root mount still
        // resolves (the nominal-path regression guard).
        let disks = vec![
            DiskCapacity {
                mount_point: PathBuf::from("/"),
                total_space: 1_000 * 1_000_000_000,
                available_space: 500 * 1_000_000_000,
            },
            DiskCapacity {
                mount_point: PathBuf::from("/var"),
                total_space: 200 * 1_000_000_000,
                available_space: 100 * 1_000_000_000,
            },
            DiskCapacity {
                mount_point: PathBuf::from("/var/lib"),
                total_space: 300 * 1_000_000_000,
                available_space: 150 * 1_000_000_000,
            },
        ];

        assert_eq!(
            storage_capacity_for(&disks, Path::new("/var/lib/docker/overlay2"))
                .expect("capacity of the longest-matching mount"),
            (300, 150)
        );
        assert_eq!(
            storage_capacity_for(&disks, Path::new("/etc")).expect("capacity on /"),
            (1_000, 500)
        );
    }
}
