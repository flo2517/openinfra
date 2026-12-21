//! ADR-065 §2: one WireGuard key pair per meshed lease, generated here, kept
//! in a mode-0600 file across restarts and destroyed when the lease leaves.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rand::{rngs::OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::secret::Key;

const SUFFIX: &str = ".wgkey";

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
        Ok(Self { dir })
    }

    fn path(&self, lease_id: u64) -> PathBuf {
        self.dir.join(format!("{lease_id}{SUFFIX}"))
    }

    /// The lease's private key, created on first use. A damaged file is an
    /// error, never silently replaced: the public half may be on-chain.
    pub fn private_key(&self, lease_id: u64) -> io::Result<Key> {
        let path = self.path(lease_id);
        match File::open(&path) {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                bytes.try_into().map(Key).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "mesh key file is not 32 bytes")
                })
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.create(lease_id),
            Err(error) => Err(error),
        }
    }

    fn create(&self, lease_id: u64) -> io::Result<Key> {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        // Written aside then renamed, so a crash leaves no half key.
        let staging = self.dir.join(format!("{lease_id}.tmp"));
        let _ = fs::remove_file(&staging);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&staging, self.path(lease_id))?;
        File::open(&self.dir)?.sync_all()?;
        Ok(Key(bytes))
    }

    /// The half that goes on-chain with `publish_mesh_key`.
    pub fn public_key(&self, lease_id: u64) -> io::Result<Key> {
        Ok(public_of(&self.private_key(lease_id)?))
    }

    pub fn destroy(&self, lease_id: u64) -> io::Result<()> {
        match fs::remove_file(self.path(lease_id)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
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
        let store = KeyStore::open(dir.path()).unwrap();
        fs::write(store.path(3), b"short").unwrap();
        assert_eq!(
            store.private_key(3).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read(store.path(3)).unwrap(), b"short");
    }
}
