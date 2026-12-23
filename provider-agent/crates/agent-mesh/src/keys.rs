//! ADR-065 §2: one WireGuard key pair per meshed lease, generated here, kept
//! in a mode-0600 file across restarts and destroyed when the lease leaves.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rand::{rngs::OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::secret::Key;

const SUFFIX: &str = ".wgkey";
/// The key that will replace the current one once the chain shows it.
const NEXT_SUFFIX: &str = ".next";
const STAGING_SUFFIX: &str = ".tmp";

/// Neither the group nor anyone else may have access to key material.
fn require_private(metadata: &fs::Metadata, what: &str) -> io::Result<()> {
    if metadata.permissions().mode() & 0o077 == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{what} is accessible to other users"),
        ))
    }
}

pub struct KeyStore {
    dir: PathBuf,
}

impl KeyStore {
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        // The mode above applies only to what was just created.
        require_private(&fs::metadata(&dir)?, "mesh key directory")?;
        Ok(Self { dir })
    }

    fn path(&self, lease_id: u64) -> PathBuf {
        self.dir.join(format!("{lease_id}{SUFFIX}"))
    }

    /// The lease's private key, created on first use. A damaged file is an
    /// error, never silently replaced: the public half may be on-chain.
    pub fn private_key(&self, lease_id: u64) -> io::Result<Key> {
        self.read_or_create(&self.path(lease_id), lease_id)
    }

    /// The key that will take over from the current one, created on first use.
    pub fn stage(&self, lease_id: u64) -> io::Result<Key> {
        self.read_or_create(&self.next_path(lease_id), lease_id)
    }

    pub fn staged(&self, lease_id: u64) -> io::Result<Option<Key>> {
        match self.read(&self.next_path(lease_id)) {
            Ok(key) => Ok(Some(key)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Makes the staged key the current one.
    pub fn promote(&self, lease_id: u64) -> io::Result<()> {
        fs::rename(self.next_path(lease_id), self.path(lease_id))?;
        self.sync_dir()
    }

    fn next_path(&self, lease_id: u64) -> PathBuf {
        self.dir.join(format!("{lease_id}{NEXT_SUFFIX}"))
    }

    fn read_or_create(&self, path: &Path, lease_id: u64) -> io::Result<Key> {
        match self.read(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.create(path, lease_id),
            other => other,
        }
    }

    fn read(&self, path: &Path) -> io::Result<Key> {
        let mut file = File::open(path)?;
        require_private(&file.metadata()?, "mesh key file")?;
        // One byte more than a key, so that a longer file shows as damaged.
        let mut bytes = Zeroizing::new([0u8; 33]);
        let mut length = 0;
        while length < bytes.len() {
            match file.read(&mut bytes[length..])? {
                0 => break,
                read => length += read,
            }
        }
        let damaged = |why| io::Error::new(io::ErrorKind::InvalidData, why);
        let key = <[u8; 32]>::try_from(&bytes[..length])
            .map(Key)
            .map_err(|_| damaged("mesh key file is not 32 bytes"))?;
        if key.0 == [0; 32] {
            return Err(damaged("mesh key file is all zeros"));
        }
        Ok(key)
    }

    /// Writes a new key without ever replacing one: of two first uses of a
    /// lease, both get the key that was stored.
    fn create(&self, path: &Path, lease_id: u64) -> io::Result<Key> {
        let mut key = Key([0; 32]);
        OsRng.fill_bytes(&mut key.0);
        // Written aside then linked, so a crash leaves no half key.
        let staging = self.dir.join(format!(
            "{lease_id}.{:016x}{STAGING_SUFFIX}",
            OsRng.next_u64()
        ));
        let linked = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&staging)?;
            file.write_all(&key.0)?;
            file.sync_all()?;
            fs::hard_link(&staging, path)
        })();
        let _ = fs::remove_file(&staging);
        match linked {
            Ok(()) => {
                self.sync_dir()?;
                Ok(key)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                self.sync_dir()?;
                self.read(path)
            }
            Err(error) => Err(error),
        }
    }

    fn sync_dir(&self) -> io::Result<()> {
        File::open(&self.dir)?.sync_all()
    }

    /// The half that goes on-chain with `publish_mesh_key`.
    pub fn public_key(&self, lease_id: u64) -> io::Result<Key> {
        Ok(public_of(&self.private_key(lease_id)?))
    }

    /// Removes the lease's key, with any copy an interrupted creation left.
    pub fn destroy(&self, lease_id: u64) -> io::Result<()> {
        let gone = |path: PathBuf| match fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
        gone(self.path(lease_id))?;
        gone(self.next_path(lease_id))?;
        let prefix = format!("{lease_id}.");
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let leftover = name
                .to_str()
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(STAGING_SUFFIX));
            if leftover {
                gone(entry.path())?;
            }
        }
        // So that a removed key cannot come back after a crash.
        self.sync_dir()
    }

    /// The leases holding a key, for restart reconciliation.
    pub fn leases(&self) -> io::Result<Vec<u64>> {
        let mut leases = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let lease = name
                .to_str()
                .and_then(|name| name.strip_suffix(SUFFIX))
                .and_then(|stem| stem.parse::<u64>().ok());
            leases.extend(lease);
        }
        leases.sort_unstable();
        Ok(leases)
    }
}

pub fn public_of(private: &Key) -> Key {
    Key(PublicKey::from(&StaticSecret::from(private.0)).to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_key_is_stable_private_and_per_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open(dir.path().join("mesh")).unwrap();
        let first = store.private_key(1).unwrap();
        assert_eq!(store.private_key(1).unwrap(), first);
        assert_ne!(store.private_key(2).unwrap(), first);
        assert_ne!(store.public_key(1).unwrap(), first);
        assert_eq!(store.leases().unwrap(), vec![1, 2]);
        let mode = fs::metadata(store.path(1)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        store.destroy(1).unwrap();
        store.destroy(1).unwrap();
        assert_eq!(store.leases().unwrap(), vec![2]);
        assert_ne!(store.private_key(1).unwrap(), first);
    }

    #[test]
    fn a_damaged_key_file_is_refused_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open(dir.path().join("mesh")).unwrap();
        for damaged in [&b"short"[..], &[1; 33], &[0; 32]] {
            fs::write(store.path(3), damaged).unwrap();
            fs::set_permissions(store.path(3), fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                store.private_key(3).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(fs::read(store.path(3)).unwrap(), damaged);
        }
    }

    #[test]
    fn a_key_or_directory_open_to_others_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open(dir.path().join("mesh")).unwrap();
        store.private_key(4).unwrap();
        fs::set_permissions(store.path(4), fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            store.private_key(4).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(dir.path().join("mesh"), fs::Permissions::from_mode(0o750)).unwrap();
        let reopened = KeyStore::open(dir.path().join("mesh"));
        assert_eq!(
            reopened.err().map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn concurrent_first_uses_of_a_lease_agree_on_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open(dir.path().join("mesh")).unwrap();
        for lease_id in 0..20 {
            let start = std::sync::Barrier::new(8);
            let keys: Vec<Key> = std::thread::scope(|scope| {
                let workers: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            store.private_key(lease_id).unwrap()
                        })
                    })
                    .collect();
                workers.into_iter().map(|w| w.join().unwrap()).collect()
            });
            let stored = store.private_key(lease_id).unwrap();
            assert!(keys.iter().all(|key| *key == stored), "lease {lease_id}");
        }
        // No staging file is left behind, and destroy removes one that was.
        assert_eq!(fs::read_dir(dir.path().join("mesh")).unwrap().count(), 20);
        fs::write(dir.path().join("mesh/0.dead.tmp"), [1; 32]).unwrap();
        store.destroy(0).unwrap();
        assert_eq!(fs::read_dir(dir.path().join("mesh")).unwrap().count(), 19);
    }
}
