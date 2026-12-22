//! The Agent's per-workload secret directory (ADR-051 §3-§5, Stage 1).
//!
//! A sealed spec's secrets (`DeployRequest.secrets`) are written, once, into
//! `<secrets_dir>/<workload_id>/<name>` on a MEMORY-BACKED filesystem and
//! bind-mounted READ-ONLY into the workload's container at
//! [`SECRETS_MOUNT_PATH`]. Nothing here ever reaches the Agent's sled
//! database, a log line or an error message: errors name a secret's NAME at
//! most (ADR-051 P1, threat table "logs or error messages leak a value").
//!
//! * **Memory-backed only.** [`SecretStore::materialize`] refuses a directory
//!   that is not tmpfs or ramfs (`statfs`), so a value is never written to a
//!   disk. This is checked at write time, so an Agent that never receives a
//!   secret needs no particular filesystem.
//! * **Permissions.** The base directory is created `0700` (the host's other
//!   users cannot traverse into it); each workload directory is `0755` and
//!   each file `0444`, so the workload, which runs as whatever uid its image
//!   chooses, can read its own files through the bind mount and nothing else.
//! * **Atomic writes.** Each file is written to a temporary name, `fsync`ed,
//!   then renamed into place, so a reader never sees a partial value. (Live
//!   rotation, ADR-051 Stage 2, reuses the same write.)
//! * **Erasure.** [`SecretStore::erase`] overwrites every file with zeros,
//!   removes it, then removes the directory, and is idempotent. It runs when
//!   the workload stops or its deploy fails.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use agent_api::proto::SecretFile;
use agent_api::secrets::validate_secrets;
use uuid::Uuid;

use crate::ExecutorError;

/// Where the secret directory appears inside the workload's container.
pub const SECRETS_MOUNT_PATH: &str = "/run/openinfra/secrets";

/// `statfs` magic numbers of the memory-backed filesystems (linux/magic.h).
const TMPFS_MAGIC: i64 = 0x0102_1994;
const RAMFS_MAGIC: i64 = 0x8584_58f6;

/// True for a filesystem whose contents never reach a disk.
fn is_memory_backed(f_type: i64) -> bool {
    f_type == TMPFS_MAGIC || f_type == RAMFS_MAGIC
}

#[derive(Debug, Clone)]
pub struct SecretStore {
    base: PathBuf,
    require_memory_backed: bool,
}

impl SecretStore {
    /// A store rooted at `base`. Nothing is created until a secret arrives.
    pub fn new(base: impl Into<PathBuf>) -> Self {
        Self {
            base: base.into(),
            require_memory_backed: true,
        }
    }

    /// Test seam: allows an ordinary (disk) directory.
    #[cfg(test)]
    pub(crate) fn allowing_disk(base: impl Into<PathBuf>) -> Self {
        Self {
            base: base.into(),
            require_memory_backed: false,
        }
    }

    /// The host directory holding `workload_id`'s secrets (not created here).
    pub fn dir_for(&self, workload_id: &str) -> PathBuf {
        self.base.join(workload_id)
    }

    /// Writes `secrets` for `workload_id` and returns the host directory to
    /// bind-mount. Any failure erases whatever was written. Values are never
    /// formatted into the returned error.
    pub fn materialize(
        &self,
        workload_id: &str,
        secrets: &[SecretFile],
    ) -> Result<PathBuf, ExecutorError> {
        // The id becomes a path component: it must be a UUID (the same gate
        // the executor applies), never a path.
        Uuid::parse_str(workload_id)
            .map_err(|_| ExecutorError::InvalidRequest("workload_id must be a UUID".to_string()))?;
        validate_secrets(secrets).map_err(|reason| {
            ExecutorError::InvalidRequest(format!("the spec's secrets are refused: {reason}"))
        })?;
        let result = self.write_all(workload_id, secrets);
        if result.is_err() {
            let _ = self.erase(workload_id);
        }
        result
    }

    fn write_all(
        &self,
        workload_id: &str,
        secrets: &[SecretFile],
    ) -> Result<PathBuf, ExecutorError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.base)
            .map_err(|e| io_error("create the secrets directory", &e))?;
        // A base that already exists keeps its mode, so check it: a base another account can enter
        // would expose every secret under it. Refused, never silently changed.
        let base_mode = fs::metadata(&self.base)
            .map_err(|e| io_error("inspect the secrets directory", &e))?
            .permissions()
            .mode()
            & 0o7777;
        if base_mode & 0o077 != 0 {
            return Err(ExecutorError::InvalidRequest(format!(
                "the secrets directory {} has mode {base_mode:04o}: other accounts can reach \
                 the secrets under it. Set it with `chmod 700 {}`",
                self.base.display(),
                self.base.display()
            )));
        }
        if self.require_memory_backed {
            let f_type = filesystem_type(&self.base)
                .map_err(|e| io_error("inspect the secrets directory's filesystem", &e))?;
            if !is_memory_backed(f_type) {
                return Err(ExecutorError::InvalidRequest(format!(
                    "the secrets directory {} is not on a memory-backed filesystem (tmpfs or \
                     ramfs): refusing to write secrets to a disk (ADR-051 §5)",
                    self.base.display()
                )));
            }
        }
        let dir = self.dir_for(workload_id);
        // A leftover directory from a crashed earlier attempt is erased, so a
        // retry never mixes old and new values.
        self.erase(workload_id)?;
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&dir)
            .map_err(|e| io_error("create the workload's secret directory", &e))?;
        // `mode` above is masked by the umask; set it exactly.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))
            .map_err(|e| io_error("set the workload's secret directory mode", &e))?;
        for secret in secrets {
            write_atomic(&dir, &secret.name, &secret.value)
                .map_err(|e| io_error(&format!("write secret {:?}", secret.name), &e))?;
        }
        Ok(dir)
    }

    /// Overwrites each file with zeros, removes it, and removes the workload's
    /// directory. Idempotent: a missing directory is success.
    pub fn erase(&self, workload_id: &str) -> Result<(), ExecutorError> {
        if Uuid::parse_str(workload_id).is_err() {
            return Err(ExecutorError::InvalidRequest(
                "workload_id must be a UUID".to_string(),
            ));
        }
        let dir = self.dir_for(workload_id);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_error("read the workload's secret directory", &e)),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            zero_and_remove(&path).map_err(|e| io_error("erase a secret file", &e))?;
        }
        fs::remove_dir(&dir).map_err(|e| io_error("remove the workload's secret directory", &e))
    }
}

/// An I/O error as an `ExecutorError`, without any secret content: the context
/// string names the operation (and, for a write, the secret's name).
fn io_error(context: &str, error: &std::io::Error) -> ExecutorError {
    ExecutorError::Engine(format!("secrets: could not {context}: {error}"))
}

fn write_atomic(dir: &Path, name: &str, value: &[u8]) -> std::io::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(value)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444))?;
    fs::rename(&tmp, dir.join(name))
}

fn zero_and_remove(path: &Path) -> std::io::Result<()> {
    let len = fs::metadata(path)?.len();
    if len > 0 {
        // Files are 0444: take write permission back before zeroing.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let mut file: File = OpenOptions::new().write(true).open(path)?;
        let zeros = [0u8; 4096];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..chunk])?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }
    fs::remove_file(path)
}

fn filesystem_type(path: &Path) -> std::io::Result<i64> {
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has a NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string and `stat` is a
    // properly sized, zero-initialized out-parameter owned by this frame.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat.f_type as i64)
}

#[cfg(test)]
mod tests {
    /// A temporary base with owner-only mode, as a real secrets base must be.
    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn private_tempdir_in(parent: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir_in(parent).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    use super::*;

    const WORKLOAD: &str = "67e55044-10b1-426f-9247-bb680e5fe0c8";

    fn secret(name: &str, value: &str) -> SecretFile {
        SecretFile {
            name: name.to_string(),
            value: value.as_bytes().to_vec(),
        }
    }

    #[test]
    fn materialize_writes_read_only_files_with_the_exact_modes() {
        let tmp = private_tempdir();
        let store = SecretStore::allowing_disk(tmp.path().join("secrets"));
        let dir = store
            .materialize(
                WORKLOAD,
                &[secret("db-password", "hunter2"), secret("api.key", "k")],
            )
            .unwrap();
        assert_eq!(dir, store.dir_for(WORKLOAD));
        assert_eq!(fs::read(dir.join("db-password")).unwrap(), b"hunter2");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join("db-password")), 0o444);
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(mode(&tmp.path().join("secrets")), 0o700);
        // No temporary file is left behind.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }

    #[test]
    fn erase_removes_everything_and_is_idempotent() {
        let tmp = private_tempdir();
        let store = SecretStore::allowing_disk(tmp.path());
        let dir = store
            .materialize(WORKLOAD, &[secret("a", "value")])
            .unwrap();
        // Keep a handle open on the file to observe the zeroing: the bytes the
        // inode held are overwritten before the unlink.
        let held = File::open(dir.join("a")).unwrap();
        store.erase(WORKLOAD).unwrap();
        assert!(!dir.exists());
        use std::os::unix::fs::FileExt as _;
        let mut buf = [0u8; 5];
        held.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(buf, [0u8; 5], "the value must be zeroed before unlink");
        store.erase(WORKLOAD).unwrap();
    }

    #[test]
    fn a_retry_replaces_a_leftover_directory() {
        let tmp = private_tempdir();
        let store = SecretStore::allowing_disk(tmp.path());
        store.materialize(WORKLOAD, &[secret("old", "1")]).unwrap();
        let dir = store.materialize(WORKLOAD, &[secret("new", "2")]).unwrap();
        assert!(!dir.join("old").exists());
        assert_eq!(fs::read(dir.join("new")).unwrap(), b"2");
    }

    #[test]
    fn invalid_input_is_refused_and_writes_nothing() {
        let tmp = private_tempdir();
        let store = SecretStore::allowing_disk(tmp.path());
        assert!(store
            .materialize("not-a-uuid", &[secret("a", "v")])
            .is_err());
        assert!(store.materialize("../escape", &[secret("a", "v")]).is_err());
        let canary = "CANARY-VALUE-123";
        let error = store
            .materialize(WORKLOAD, &[secret("../x", canary)])
            .unwrap_err()
            .to_string();
        assert!(!error.contains(canary), "value leaked: {error}");
        assert!(!store.dir_for(WORKLOAD).exists());
    }

    #[test]
    fn a_disk_backed_directory_is_refused_for_the_real_store() {
        // Only memory-backed filesystems are accepted; the predicate is exact.
        assert!(is_memory_backed(TMPFS_MAGIC));
        assert!(is_memory_backed(RAMFS_MAGIC));
        assert!(!is_memory_backed(0xEF53)); // ext4
        assert!(!is_memory_backed(0x5846_5342)); // xfs
                                                 // And the real check reads the live filesystem: /dev/shm is tmpfs
                                                 // where it exists; the Agent's current directory is not asserted.
        if Path::new("/dev/shm").exists() {
            let f_type = filesystem_type(Path::new("/dev/shm")).unwrap();
            assert!(is_memory_backed(f_type));
            let dir = private_tempdir_in("/dev/shm");
            let store = SecretStore::new(dir.path());
            let out = store.materialize(WORKLOAD, &[secret("a", "v")]).unwrap();
            assert_eq!(fs::read(out.join("a")).unwrap(), b"v");
            store.erase(WORKLOAD).unwrap();
        }
    }
}

#[cfg(test)]
mod base_mode_tests {
    use super::*;

    fn one_secret() -> Vec<SecretFile> {
        vec![SecretFile {
            name: "postgres_password".to_string(),
            value: b"pw-123-abc".to_vec(),
        }]
    }

    #[test]
    fn a_base_other_accounts_can_enter_is_refused_and_left_unchanged() {
        let base = std::env::temp_dir().join(format!("secret-base-open-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        let store = SecretStore::allowing_disk(&base);
        let id = Uuid::new_v4().to_string();
        let err = store.materialize(&id, &one_secret()).unwrap_err();
        assert!(err.to_string().contains("chmod 700"), "{err}");
        let mode = fs::metadata(&base).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "the base mode must not be changed silently");
        assert!(!store.dir_for(&id).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_base_only_its_owner_can_enter_is_accepted() {
        let base = std::env::temp_dir().join(format!("secret-base-owner-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let store = SecretStore::allowing_disk(&base);
        let id = Uuid::new_v4().to_string();
        store.materialize(&id, &one_secret()).unwrap();
        assert!(store.dir_for(&id).join("postgres_password").exists());
        let _ = fs::remove_dir_all(&base);
    }
}
