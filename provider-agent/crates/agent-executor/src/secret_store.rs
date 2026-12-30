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
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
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

/// The keys a secret directory may be named by: a workload's UUID, or a database's key, which is
/// the prefix `pgdb-` and a UUID. A tenant's workload id is always a plain UUID, so no tenant can
/// name a database's directory.
pub fn is_secret_key(id: &str) -> bool {
    // `pgdb-init-<uuid>` is a database's init folder; it cannot meet a `pgdb-<uuid>` key.
    if let Some(rest) = id.strip_prefix("pgdb-init-") {
        return Uuid::parse_str(rest).is_ok();
    }
    // `pgdb-marker-<uuid>` holds the expected marker bytes of a database's helper (first-start design).
    if let Some(rest) = id.strip_prefix("pgdb-marker-") {
        return Uuid::parse_str(rest).is_ok();
    }
    if let Some(rest) = id.strip_prefix("pgdb-") {
        return Uuid::parse_str(rest).is_ok();
    }
    Uuid::parse_str(id).is_ok()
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
        self.materialize_with(workload_id, secrets, &[])
    }

    /// Like `materialize`, with an owner and a mode for the files named in `modes`. A file not named
    /// keeps the default (mode 0444, owned by the Agent).: a database's key must be 0400 and owned by
    /// the user that reads it in its image; the owner is set only when given, and a failed chown refuses.
    pub fn materialize_with(
        &self,
        workload_id: &str,
        secrets: &[SecretFile],
        modes: &[(&str, FileMode)],
    ) -> Result<PathBuf, ExecutorError> {
        // The id becomes a path component: it must be a UUID (the same gate
        // the executor applies), never a path.
        if !is_secret_key(workload_id) {
            return Err(ExecutorError::InvalidRequest(
                "workload_id must be a UUID".to_string(),
            ));
        }
        validate_secrets(secrets).map_err(|reason| {
            ExecutorError::InvalidRequest(format!("the spec's secrets are refused: {reason}"))
        })?;
        let result = self.write_all(workload_id, secrets, modes);
        if result.is_err() {
            let _ = self.erase(workload_id);
        }
        result
    }

    fn write_all(
        &self,
        workload_id: &str,
        secrets: &[SecretFile],
        modes: &[(&str, FileMode)],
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
        // a mode entry that names no secret of this request is refused, never ignored: a typo would
        // leave a key at the default mode.
        for (name, _) in modes {
            if !secrets.iter().any(|secret| secret.name == *name) {
                return Err(ExecutorError::InvalidRequest(format!(
                    "a file mode names {name:?}, which is not among the secrets: nothing was written"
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
            let mode = modes
                .iter()
                .find(|(name, _)| *name == secret.name)
                .map(|(_, mode)| *mode)
                .unwrap_or(FileMode::DEFAULT);
            write_atomic(&dir, &secret.name, &secret.value, mode)
                .map_err(|e| io_error(&format!("write secret {:?}", secret.name), &e))?;
        }
        Ok(dir)
    }

    /// ADR-051 §4 step 5 (live rotation): replaces one existing secret file of
    /// a running workload with `value`, atomically (temp file, `fsync`, rename),
    /// so the container reads the new value without a restart. Only a file that
    /// already exists can be rotated; a new name is refused, because the mount
    /// is fixed when the workload starts. The same memory-backed check as the
    /// initial write applies. Values are never formatted into the error.
    pub fn rotate(&self, workload_id: &str, name: &str, value: &[u8]) -> Result<(), ExecutorError> {
        if !is_secret_key(workload_id) {
            return Err(ExecutorError::InvalidRequest(
                "workload_id must be a UUID".to_string(),
            ));
        }
        // The validation copy is wiped as soon as the check has run (SU8).
        let mut probe = [SecretFile {
            name: name.to_string(),
            value: value.to_vec(),
        }];
        let checked = validate_secrets(&probe);
        for file in probe.iter_mut() {
            zeroize::Zeroize::zeroize(&mut file.value);
        }
        checked.map_err(|reason| {
            ExecutorError::InvalidRequest(format!("the rotated secret is refused: {reason}"))
        })?;
        if self.require_memory_backed {
            let f_type = filesystem_type(&self.base)
                .map_err(|e| io_error("inspect the secrets directory's filesystem", &e))?;
            if !is_memory_backed(f_type) {
                return Err(ExecutorError::InvalidRequest(
                    "the secrets directory is not memory-backed: refusing to rotate onto a disk (ADR-051 §5)"
                        .to_string(),
                ));
            }
        }
        let dir = self.dir_for(workload_id);
        if !dir.join(name).is_file() {
            return Err(ExecutorError::InvalidRequest(format!(
                "no secret named {name:?} is mounted for this workload"
            )));
        }
        // A temp file left by a crashed earlier rotation would make create_new
        // fail for every later attempt, so it is removed first.
        let _ = fs::remove_file(dir.join(format!(".{name}.tmp")));
        // A rotated file keeps its mode and its owner. A file whose mode cannot be read is
        // refused, never rewritten with the default: a 0400 key must not turn into a 0444 one.
        let current =
            fs::metadata(dir.join(name)).map_err(|e| io_error("read the secret's mode", &e))?;
        let file_mode = FileMode {
            mode: current.permissions().mode() & 0o7777,
            owner: Some(current.uid()),
        };
        write_atomic(&dir, name, value, file_mode)
            .map_err(|e| io_error(&format!("rotate secret {name:?}"), &e))
    }

    /// Overwrites each file with zeros, removes it, and removes the workload's
    /// directory. Idempotent: a missing directory is success.
    pub fn erase(&self, workload_id: &str) -> Result<(), ExecutorError> {
        if !is_secret_key(workload_id) {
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

/// The Agent's rotation sink (ADR-051 §4 step 5): maps a lease to the workload
/// that runs it, then rotates the named file in that workload's mount. The
/// lease-to-workload map is supplied by the caller from the Agent's own record
/// of running workloads, never from the mailbox.
// Constructed by the Agent's acceptance loop, which lands with the deploy-path
// slice (after #433, #438, #444). Until then only the tests build it.
#[allow(dead_code)]
pub struct LeaseSecretMount<F>
where
    F: Fn(u64) -> Option<String> + Send + Sync,
{
    pub store: SecretStore,
    pub workload_for_lease: F,
}

impl<F> agent_core::secret_rotation::SecretMount for LeaseSecretMount<F>
where
    F: Fn(u64) -> Option<String> + Send + Sync,
{
    fn write_atomic(
        &self,
        lease_id: u64,
        secret_name: &str,
        value: &[u8],
    ) -> Result<(), agent_core::secret_rotation::Failed> {
        let workload_id =
            (self.workload_for_lease)(lease_id).ok_or(agent_core::secret_rotation::Failed)?;
        self.store
            .rotate(&workload_id, secret_name, value)
            .map_err(|_| agent_core::secret_rotation::Failed)
    }
}

/// An I/O error as an `ExecutorError`, without any secret content: the context
/// string names the operation (and, for a write, the secret's name).
fn io_error(context: &str, error: &std::io::Error) -> ExecutorError {
    ExecutorError::Engine(format!("secrets: could not {context}: {error}"))
}

/// The owner and mode of one file of a mount. The default is 0444, owned by the Agent (what the mount
/// always did). A given owner is applied with chown, which needs the privilege to do it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMode {
    pub mode: u32,
    pub owner: Option<u32>,
}

impl FileMode {
    pub const DEFAULT: FileMode = FileMode {
        mode: 0o444,
        owner: None,
    };
}

fn write_atomic(dir: &Path, name: &str, value: &[u8], file_mode: FileMode) -> std::io::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(value)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(file_mode.mode))?;
    if let Some(owner) = file_mode.owner {
        std::os::unix::fs::chown(&tmp, Some(owner), None)?;
    }
    fs::rename(&tmp, dir.join(name))
}

/// A file the Agent handed to a database's server user is owned by that user, mode 0400 or 0444. Only its
/// owner can change it, so the Agent takes it back first: the owner becomes the directory's owner (the
/// Agent's own uid), and the mode 0600. This needs the same chown right the hand-over needed (agent-cli
/// refuses without it), and it fails, rather than skipping, when that right is missing.
fn take_back_for_erase(path: &Path) -> std::io::Result<()> {
    let agent_uid = fs::metadata(path.parent().unwrap_or(path))?.uid();
    if fs::metadata(path)?.uid() != agent_uid {
        std::os::unix::fs::chown(path, Some(agent_uid), None)?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

fn zero_and_remove(path: &Path) -> std::io::Result<()> {
    let len = fs::metadata(path)?.len();
    if len > 0 {
        take_back_for_erase(path)?;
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

    /// A server-owned file is erased by the Agent, which takes it back first. Needs CAP_CHOWN, as the
    /// hand-over does: this is the case the suite hit, a 0400 file owned by the server's uid.
    #[test]
    fn erasing_a_file_the_server_user_owns_takes_it_back_first() {
        let dir = private_tempdir();
        let path = dir.path().join("server.key");
        fs::write(&path, b"key-bytes").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let agent_uid = fs::metadata(dir.path()).unwrap().uid();
        // Only a process with CAP_CHOWN can hand a file over. Without it the file stays the Agent's own, and
        // the erase of a 0400 file is still checked; suite 93 covers the hand-over on a real daemon.
        match std::os::unix::fs::chown(&path, Some(999), None) {
            Err(error) if error.kind() != std::io::ErrorKind::PermissionDenied => {
                panic!("chown: {error}")
            }
            _ => {}
        }
        zero_and_remove(&path).expect("erase");
        assert!(!path.exists());
        assert_eq!(agent_uid, fs::metadata(dir.path()).unwrap().uid());
    }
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

#[cfg(test)]
mod rotation_tests {
    use super::*;
    use agent_core::secret_rotation::{Failed, SecretMount};

    fn file(name: &str, value: &[u8]) -> SecretFile {
        SecretFile {
            name: name.to_string(),
            value: value.to_vec(),
        }
    }

    fn mounted(tmp: &tempfile::TempDir, workload: &str) -> SecretStore {
        let store = SecretStore::allowing_disk(tmp.path().join("secrets"));
        store
            .materialize(workload, &[file("db-password", b"first")])
            .unwrap();
        store
    }

    #[test]
    fn rotate_replaces_the_file_and_keeps_it_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Uuid::new_v4().to_string();
        let store = mounted(&tmp, &w);
        store.rotate(&w, "db-password", b"second").unwrap();
        let path = store.dir_for(&w).join("db-password");
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o444
        );
        assert!(!store.dir_for(&w).join(".db-password.tmp").exists());
    }

    #[test]
    fn rotate_refuses_a_name_that_was_not_mounted_at_start() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Uuid::new_v4().to_string();
        let store = mounted(&tmp, &w);
        assert!(store.rotate(&w, "new-name", b"x").is_err());
        assert!(!store.dir_for(&w).join("new-name").exists());
    }

    #[test]
    fn rotate_refuses_a_non_uuid_workload_and_a_bad_name() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Uuid::new_v4().to_string();
        let store = mounted(&tmp, &w);
        assert!(store.rotate("../escape", "db-password", b"x").is_err());
        assert!(store.rotate(&w, "../etc", b"x").is_err());
    }

    #[test]
    fn rotate_refuses_an_oversize_value() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Uuid::new_v4().to_string();
        let store = mounted(&tmp, &w);
        let big = vec![7u8; 64 * 1024 + 1];
        assert!(store.rotate(&w, "db-password", &big).is_err());
        assert_eq!(
            fs::read(store.dir_for(&w).join("db-password")).unwrap(),
            b"first"
        );
    }

    #[test]
    fn a_stale_temp_file_from_a_crash_does_not_block_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Uuid::new_v4().to_string();
        let store = mounted(&tmp, &w);
        fs::write(store.dir_for(&w).join(".db-password.tmp"), b"leftover").unwrap();
        store.rotate(&w, "db-password", b"second").unwrap();
        assert_eq!(
            fs::read(store.dir_for(&w).join("db-password")).unwrap(),
            b"second"
        );
    }

    #[test]
    fn a_refusal_never_carries_the_value() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Uuid::new_v4().to_string();
        let store = mounted(&tmp, &w);
        let secret = b"hunter2-canary-value";
        let err = store.rotate(&w, "../bad", secret).unwrap_err();
        assert!(!format!("{err:?}").contains("hunter2"));
    }

    #[test]
    fn lease_mount_maps_the_lease_to_its_workload_or_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Uuid::new_v4().to_string();
        let mount = LeaseSecretMount {
            store: mounted(&tmp, &w),
            workload_for_lease: {
                let w = w.clone();
                move |lease: u64| if lease == 7 { Some(w.clone()) } else { None }
            },
        };
        mount.write_atomic(7, "db-password", b"via-lease").unwrap();
        assert_eq!(
            fs::read(mount.store.dir_for(&w).join("db-password")).unwrap(),
            b"via-lease"
        );
        assert_eq!(mount.write_atomic(8, "db-password", b"x"), Err(Failed));
    }
}

#[cfg(test)]
mod key_space_tests {
    use super::is_secret_key;

    #[test]
    fn a_database_key_is_not_a_workload_id_and_the_plain_uuid_is_still_a_key() {
        let uuid = "0f8fad5b-d9cb-469f-a165-70867728950e";
        assert!(is_secret_key(uuid));
        assert!(is_secret_key(&format!("pgdb-{uuid}")));
        assert!(!is_secret_key(&format!("pgdb-{uuid}/../x")));
        assert!(!is_secret_key("pgdb-not-a-uuid"));
        assert!(!is_secret_key(".."));
        // A tenant's workload id must be a plain UUID: the database form does not parse as one.
        assert!(uuid::Uuid::parse_str(&format!("pgdb-{uuid}")).is_err());
    }
}

#[cfg(test)]
mod file_mode_tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn a_named_file_gets_its_mode_and_the_others_keep_the_default() {
        let base = std::env::temp_dir().join(format!("secret-modes-{}", Uuid::new_v4()));
        let store = SecretStore::allowing_disk(&base);
        let id = format!("pgdb-{}", Uuid::new_v4());
        let files = [
            SecretFile {
                name: "server.key".into(),
                value: b"key".to_vec(),
            },
            SecretFile {
                name: "pg_hba.conf".into(),
                value: b"hba".to_vec(),
            },
        ];
        let dir = store
            .materialize_with(
                &id,
                &files,
                &[(
                    "server.key",
                    FileMode {
                        mode: 0o400,
                        owner: None,
                    },
                )],
            )
            .expect("materialize");
        let mode = |n: &str| std::fs::metadata(dir.join(n)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("server.key"), 0o400);
        assert_eq!(mode("pg_hba.conf"), 0o444);
        // A rotation keeps the mode the file was written with, and its owner.
        let owner_before = std::fs::metadata(dir.join("server.key")).unwrap().uid();
        store.rotate(&id, "server.key", b"key-2").expect("rotate");
        assert_eq!(mode("server.key"), 0o400);
        assert_eq!(
            std::fs::metadata(dir.join("server.key")).unwrap().uid(),
            owner_before
        );
        // a mode entry that names no secret of the request is refused, and nothing is written.
        let other = format!("pgdb-{}", Uuid::new_v4());
        let typo = store.materialize_with(
            &other,
            &files,
            &[(
                "server.kye",
                FileMode {
                    mode: 0o400,
                    owner: None,
                },
            )],
        );
        assert!(typo.is_err());
        assert!(!store.dir_for(&other).exists());
        let _ = std::fs::remove_dir_all(base);
    }
}
