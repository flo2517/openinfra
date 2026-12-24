//! The database's secrets on disk, encrypted, so that a reboot does not lose them (DP16 sections 6 and 9).
//!
//! The memory mount is empty after a reboot. The Agent keeps one encrypted copy of the database's
//! secret files per database, under its own key file: both owner-only, on the same disk as the data
//! volume. A start with an empty mount decrypts the copy into it. The copy is authenticated and bound
//! to the database id, the lease, the chain's genesis and the volume, so it cannot be swapped with
//! another database's copy. It is replaced in one step (write, then rename), so a reboot in the
//! middle of a rotation finds either the old copy or the new one, never neither.
//!
//! Erased with its volume, never by a clean stop: a stopped database starts again from the copy.
//! Backups and snapshots never include this directory; they copy volumes only.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use uuid::Uuid;

use crate::PgError;

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const AAD_TAG: &str = "openinfra-pgdb-copy-v1";

/// What the copy is bound to. A copy that is opened with another binding is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyBinding {
    pub lease_id: String,
    pub genesis: [u8; 32],
    pub volume_name: String,
}

/// The directory of copies and key files. Owner-only, checked at every use.
#[derive(Debug, Clone)]
pub struct CopyStore {
    base: PathBuf,
}

fn refused(message: &str) -> PgError {
    PgError::Refused(message.to_string())
}

fn io(action: &str, error: &std::io::Error) -> PgError {
    // The OS error text names paths only; secret bytes never reach an error.
    PgError::Refused(format!("{action}: {}", error.kind()))
}

impl CopyStore {
    pub fn new(base: impl Into<PathBuf>) -> Self {
        Self { base: base.into() }
    }

    fn parse(workload: &str) -> Result<Uuid, PgError> {
        let bare = workload
            .strip_prefix(crate::DATABASE_RECORD_PREFIX_FOR_COPY)
            .unwrap_or(workload);
        Uuid::parse_str(bare).map_err(|_| refused("the database id is not a UUID"))
    }

    fn key_path(&self, workload: Uuid) -> PathBuf {
        self.base.join(format!("{workload}.key"))
    }

    fn copy_path(&self, workload: Uuid) -> PathBuf {
        self.base.join(format!("{workload}.copy"))
    }

    fn tmp_path(&self, workload: Uuid) -> PathBuf {
        self.base.join(format!("{workload}.copy.tmp"))
    }

    /// Creates the base at mode 0700 if missing, and refuses a base other accounts can enter.
    pub fn ensure_base(&self) -> Result<(), PgError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.base)
            .map_err(|e| io("create the copy directory", &e))?;
        let mode = fs::metadata(&self.base)
            .map_err(|e| io("inspect the copy directory", &e))?
            .permissions()
            .mode()
            & 0o7777;
        if mode & 0o077 != 0 {
            return Err(PgError::Refused(format!(
                "the copy directory has mode {mode:04o}: other accounts can reach the copies"
            )));
        }
        Ok(())
    }

    /// Loads the database's key, or makes it (owner-only, never overwritten).
    fn load_or_create_key(&self, workload: Uuid) -> Result<[u8; KEY_LEN], PgError> {
        let path = self.key_path(workload);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                let mut key = [0u8; KEY_LEN];
                rand::thread_rng().fill_bytes(&mut key);
                file.write_all(&key).map_err(|e| io("write the key", &e))?;
                file.sync_all().map_err(|e| io("sync the key", &e))?;
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => self.read_key(workload),
            Err(e) => Err(io("create the key", &e)),
        }
    }

    fn read_key(&self, workload: Uuid) -> Result<[u8; KEY_LEN], PgError> {
        let path = self.key_path(workload);
        check_owner_only(&path)?;
        let mut bytes = Vec::new();
        fs::File::open(&path)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|e| io("read the key", &e))?;
        <[u8; KEY_LEN]>::try_from(bytes.as_slice())
            .map_err(|_| refused("the database's key file is not the right size"))
    }

    /// Writes (or replaces) the copy of `files`. The old copy stays until the new one is complete.
    pub fn write_copy(
        &self,
        workload: &str,
        binding: &CopyBinding,
        files: &[(String, Vec<u8>)],
    ) -> Result<(), PgError> {
        let workload = Self::parse(workload)?;
        self.ensure_base()?;
        let key = self.load_or_create_key(workload)?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let plain = encode(files)?;
        let aad = aad(workload, binding);
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| refused("the copy cannot be sealed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&sealed);

        // Complete the new copy in a temporary file, then rename it over the old one.
        let tmp = self.tmp_path(workload);
        let _ = fs::remove_file(&tmp);
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| io("create the copy", &e))?;
            file.write_all(&out).map_err(|e| io("write the copy", &e))?;
            file.sync_all().map_err(|e| io("sync the copy", &e))?;
        }
        fs::rename(&tmp, self.copy_path(workload)).map_err(|e| io("replace the copy", &e))?;
        fs::File::open(&self.base)
            .and_then(|d| d.sync_all())
            .map_err(|e| io("sync the copy directory", &e))?;
        Ok(())
    }

    /// Opens the copy under `binding`. Any failure is the same refusal, so nothing says which check failed.
    pub fn read_copy(
        &self,
        workload: &str,
        binding: &CopyBinding,
    ) -> Result<Vec<(String, Vec<u8>)>, PgError> {
        let workload = Self::parse(workload)?;
        let open_failed = || refused("the database's copy cannot be opened: nothing is started");
        let key = self.read_key(workload).map_err(|_| open_failed())?;
        check_owner_only(&self.copy_path(workload)).map_err(|_| open_failed())?;
        let mut data = Vec::new();
        fs::File::open(self.copy_path(workload))
            .and_then(|mut f| f.read_to_end(&mut data))
            .map_err(|_| open_failed())?;
        if data.len() < NONCE_LEN {
            return Err(open_failed());
        }
        let (nonce, sealed) = data.split_at(NONCE_LEN);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let plain = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad(workload, binding),
                },
            )
            .map_err(|_| open_failed())?;
        decode(&plain).ok_or_else(open_failed)
    }

    /// Removes the copy and its key. Called only when the volume goes. Idempotent.
    pub fn erase(&self, workload: &str) -> Result<(), PgError> {
        let workload = Self::parse(workload)?;
        for path in [
            self.copy_path(workload),
            self.tmp_path(workload),
            self.key_path(workload),
        ] {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io("erase the copy", &e)),
            }
        }
        Ok(())
    }

    /// Whether a complete copy exists for `workload` (the key and the copy, not the temporary file).
    pub fn has_copy(&self, workload: &str) -> bool {
        Self::parse(workload)
            .map(|w| self.copy_path(w).is_file() && self.key_path(w).is_file())
            .unwrap_or(false)
    }
}

fn check_owner_only(path: &Path) -> Result<(), PgError> {
    let meta = fs::symlink_metadata(path).map_err(|e| io("inspect a copy file", &e))?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err(refused("a copy file is not an owner-only regular file"));
    }
    Ok(())
}

fn aad(workload: Uuid, binding: &CopyBinding) -> Vec<u8> {
    format!(
        "{AAD_TAG}|{workload}|{}|{}|{}",
        binding.lease_id,
        hex::encode(binding.genesis),
        binding.volume_name
    )
    .into_bytes()
}

fn encode(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, PgError> {
    let mut out = Vec::new();
    for (name, value) in files {
        let name = name.as_bytes();
        let name_len = u32::try_from(name.len()).map_err(|_| refused("a file name is too long"))?;
        let value_len = u32::try_from(value.len()).map_err(|_| refused("a file is too long"))?;
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&value_len.to_be_bytes());
        out.extend_from_slice(value);
    }
    Ok(out)
}

fn decode(mut data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    while !data.is_empty() {
        let name_len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
        data = &data[4..];
        let name = std::str::from_utf8(data.get(..name_len)?).ok()?.to_string();
        data = &data[name_len..];
        let value_len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
        data = &data[4..];
        let value = data.get(..value_len)?.to_vec();
        data = &data[value_len..];
        files.push((name, value));
    }
    Some(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        std::env::temp_dir().join(format!("pgdb-copy-{}", Uuid::new_v4()))
    }

    fn binding(genesis: u8) -> CopyBinding {
        CopyBinding {
            lease_id: "7".into(),
            genesis: [genesis; 32],
            volume_name: "openinfra-pg-data".into(),
        }
    }

    fn files(password: &str) -> Vec<(String, Vec<u8>)> {
        vec![
            (
                crate::PASSWORD_SECRET_NAME.to_string(),
                password.as_bytes().to_vec(),
            ),
            (
                crate::SERVER_KEY_NAME.to_string(),
                b"PRIVATE-KEY-BYTES".to_vec(),
            ),
        ]
    }

    #[test]
    fn a_copy_round_trips_and_is_owner_only_and_never_in_clear() {
        let base = dir();
        let store = CopyStore::new(&base);
        let id = Uuid::new_v4().to_string();
        store
            .write_copy(&id, &binding(1), &files("pw-secret-value"))
            .unwrap();
        assert_eq!(
            store.read_copy(&id, &binding(1)).unwrap(),
            files("pw-secret-value")
        );
        let bytes = fs::read(base.join(format!("{id}.copy"))).unwrap();
        assert!(!bytes.windows(9).any(|w| w == b"pw-secret"));
        assert!(!bytes.windows(7).any(|w| w == b"PRIVATE"));
        for name in [format!("{id}.copy"), format!("{id}.key")] {
            let mode = fs::metadata(base.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn a_copy_is_refused_under_another_lease_genesis_or_volume_and_without_its_key() {
        let base = dir();
        let store = CopyStore::new(&base);
        let id = Uuid::new_v4().to_string();
        store.write_copy(&id, &binding(1), &files("pw")).unwrap();
        let other_lease = CopyBinding {
            lease_id: "8".into(),
            ..binding(1)
        };
        assert!(store.read_copy(&id, &other_lease).is_err());
        assert!(store.read_copy(&id, &binding(2)).is_err());
        let other_volume = CopyBinding {
            volume_name: "other".into(),
            ..binding(1)
        };
        assert!(store.read_copy(&id, &other_volume).is_err());
        // The same copy file under another database's id is refused too.
        let other_id = Uuid::new_v4().to_string();
        fs::copy(
            base.join(format!("{id}.copy")),
            base.join(format!("{other_id}.copy")),
        )
        .unwrap();
        fs::copy(
            base.join(format!("{id}.key")),
            base.join(format!("{other_id}.key")),
        )
        .unwrap();
        assert!(store.read_copy(&other_id, &binding(1)).is_err());
        fs::remove_file(base.join(format!("{id}.key"))).unwrap();
        assert!(store.read_copy(&id, &binding(1)).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn a_tampered_copy_is_refused() {
        let base = dir();
        let store = CopyStore::new(&base);
        let id = Uuid::new_v4().to_string();
        store.write_copy(&id, &binding(1), &files("pw")).unwrap();
        let path = base.join(format!("{id}.copy"));
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(store.read_copy(&id, &binding(1)).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn a_rotation_replaces_the_copy_and_a_reboot_mid_rotation_keeps_the_old_one() {
        let base = dir();
        let store = CopyStore::new(&base);
        let id = Uuid::new_v4().to_string();
        store
            .write_copy(&id, &binding(1), &files("old-password"))
            .unwrap();
        // A crash after the temporary file was written but before the rename: the old copy still opens.
        fs::write(base.join(format!("{id}.copy.tmp")), b"half written").unwrap();
        assert_eq!(
            store.read_copy(&id, &binding(1)).unwrap(),
            files("old-password")
        );
        // The rotation completes: the new copy replaces the old one and the leftover goes.
        store
            .write_copy(&id, &binding(1), &files("new-password"))
            .unwrap();
        assert_eq!(
            store.read_copy(&id, &binding(1)).unwrap(),
            files("new-password")
        );
        assert!(!base.join(format!("{id}.copy.tmp")).exists());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn erase_removes_the_copy_and_the_key_and_is_idempotent() {
        let base = dir();
        let store = CopyStore::new(&base);
        let id = Uuid::new_v4().to_string();
        store.write_copy(&id, &binding(1), &files("pw")).unwrap();
        assert!(store.has_copy(&id));
        store.erase(&id).unwrap();
        store.erase(&id).unwrap();
        assert!(!store.has_copy(&id));
        assert!(store.read_copy(&id, &binding(1)).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn a_base_other_accounts_can_enter_is_refused() {
        let base = dir();
        fs::DirBuilder::new().mode(0o755).create(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        let store = CopyStore::new(&base);
        assert!(store.ensure_base().is_err());
        let _ = fs::remove_dir_all(base);
    }
}
