//! ADR-077 FN7: the blob store the lease mirror serves from, over the verified blob folder.
//!
//! The fetch writes a blob only after its digest matched. This store still checks what it
//! serves, on the file it returns:
//! - the file is opened without following a link or blocking on a FIFO (LS2);
//! - it is a regular file owned by the Agent's user or root and not writable by others (LS2);
//! - its bytes hash to the digest in its name, read from that same open file. The result is
//!   kept for the file's identity (device, inode, size, mtime), so each blob is hashed again
//!   only when it changes (BS1). A removed blob drops its result.
//!
//! Which lease may read a digest, and whether that lease is live, are decided in the serve path.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest as _, Sha256};

use crate::layer_dir_source::{open_blob as open_nofollow, require_trusted_entry, DirLayerSource};
use crate::lease_layers::Digest;
use crate::lease_mirror::{BlobHandle, BlobStore};

/// The identity a hash result is kept for: the file's device, inode, size and modification time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl Identity {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

/// The blob folder the mirror serves from, with the hash result kept per digest.
/// IL2: the blob folder holds layers of private images, so it is made owner-only and checked. A
/// folder that already exists with a wider mode is refused, never silently changed.
pub fn create_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "the image layers folder {} has mode {mode:04o}: other accounts can read the layers under it. Set it with `chmod 700 {}`",
                path.display(),
                path.display()
            ),
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct FolderBlobStore {
    root: PathBuf,
    verified: Mutex<HashMap<Digest, Identity>>,
}

impl FolderBlobStore {
    /// Checks the folder with the same rule as the layer source (a real directory, owned and
    /// not writable by others), then uses it as the store's folder.
    pub fn new(root: impl Into<PathBuf>) -> std::io::Result<Self> {
        let source = DirLayerSource::new(root)?;
        Ok(Self {
            root: source.root().to_path_buf(),
            verified: Mutex::new(HashMap::new()),
        })
    }

    /// The folder this store serves from.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Drops what was verified under a digest's name.
    fn forget(&self, digest: &Digest) {
        if let Ok(mut verified) = self.verified.lock() {
            verified.remove(digest);
        }
    }

    /// Whether the open file's bytes hash to the digest. Reads from offset 0 without moving
    /// the file's position, so the same descriptor can then be served from the start.
    fn hashes_to(file: &File, digest: &Digest) -> bool {
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        let mut offset = 0u64;
        loop {
            match file.read_at(&mut buf, offset) {
                Ok(0) => break,
                Ok(read) => {
                    hash.update(&buf[..read]);
                    offset += read as u64;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        let got = format!("sha256:{}", hex::encode(hash.finalize()));
        got == digest.as_str()
    }
}

impl BlobStore for FolderBlobStore {
    fn open_blob(&self, digest: &Digest) -> Option<BlobHandle> {
        let hex = digest.as_str().strip_prefix("sha256:")?;
        let path = self.root.join(hex);
        let file = match open_nofollow(&path) {
            Ok(file) => file,
            Err(_) => {
                // Gone (or a link, or a FIFO): whatever was verified under this name is no
                // longer the file, so the next open hashes again.
                self.forget(digest);
                return None;
            }
        };
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        require_trusted_entry(&path, &meta).ok()?;
        let identity = Identity::of(&meta);
        // BS5b: the map's lock is held only to read or write it, never across the hash, so one
        // large blob does not stop the checks of the others.
        let known = self.verified.lock().ok()?.get(digest) == Some(&identity);
        if !known {
            if !Self::hashes_to(&file, digest) {
                self.forget(digest);
                return None;
            }
            // BS6: the file must still be the one that was hashed (ctime cannot be set back).
            let after = file.metadata().ok().map(|m| Identity::of(&m));
            if after != Some(identity) {
                self.forget(digest);
                return None;
            }
            self.verified.lock().ok()?.insert(digest.clone(), identity);
        }
        Some(BlobHandle {
            file,
            size: meta.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn a_large_blob_check_does_not_block_another_blob() {
        let dir = tempfile::tempdir().expect("dir");
        let big = vec![7u8; 32 << 20];
        let big_digest = digest_of(&big);
        std::fs::write(dir.path().join(name_of(&big_digest)), &big).expect("write big");
        let small_digest = digest_of(b"small");
        std::fs::write(dir.path().join(name_of(&small_digest)), b"small").expect("write small");
        let store = Arc::new(FolderBlobStore::new(dir.path()).expect("store"));
        let done = Arc::new(AtomicBool::new(false));
        let (checker, finished) = (store.clone(), done.clone());
        let large = std::thread::spawn(move || {
            let served = checker.open_blob(&big_digest).is_some();
            finished.store(true, Ordering::SeqCst);
            served
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(store.open_blob(&small_digest).is_some());
        assert!(
            !done.load(Ordering::SeqCst),
            "the small blob waited for the large one's check"
        );
        assert!(large.join().expect("join"));
    }

    fn digest_of(bytes: &[u8]) -> Digest {
        Digest::of(bytes)
    }

    fn name_of(digest: &Digest) -> String {
        digest.as_str().trim_start_matches("sha256:").to_string()
    }

    #[test]
    fn a_blob_whose_bytes_match_its_name_is_served_from_its_start() {
        use std::io::Read;

        let dir = tempfile::tempdir().expect("dir");
        let digest = digest_of(b"layer bytes");
        std::fs::write(dir.path().join(name_of(&digest)), b"layer bytes").expect("write");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        let mut blob = store.open_blob(&digest).expect("served");
        assert_eq!(blob.size, 11);
        let mut bytes = Vec::new();
        blob.file.read_to_end(&mut bytes).expect("read");
        assert_eq!(bytes, b"layer bytes");
    }

    #[test]
    fn a_blob_whose_bytes_do_not_match_its_name_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let digest = digest_of(b"the real layer");
        std::fs::write(dir.path().join(name_of(&digest)), b"other bytes").expect("write");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert!(store.open_blob(&digest).is_none());
    }

    #[test]
    fn a_changed_blob_is_hashed_again_and_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let digest = digest_of(b"good");
        let path = dir.path().join(name_of(&digest));
        std::fs::write(&path, b"good").expect("write");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert!(store.open_blob(&digest).is_some());
        // Same name, other bytes: the identity changes, so the hash is run again and fails.
        std::fs::write(&path, b"evil!").expect("rewrite");
        assert!(store.open_blob(&digest).is_none());
    }

    #[test]
    fn a_removed_and_refetched_blob_is_hashed_again() {
        let dir = tempfile::tempdir().expect("dir");
        let digest = digest_of(b"layer");
        let path = dir.path().join(name_of(&digest));
        std::fs::write(&path, b"layer").expect("write");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert!(store.open_blob(&digest).is_some());
        std::fs::remove_file(&path).expect("remove");
        assert!(store.open_blob(&digest).is_none());
        std::fs::write(&path, b"layer").expect("refetch");
        assert!(store.open_blob(&digest).is_some());
    }

    #[test]
    fn a_missing_blob_is_not_served() {
        let dir = tempfile::tempdir().expect("dir");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert!(store.open_blob(&digest_of(b"absent")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_a_writable_blob_is_not_served() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let outside = tempfile::NamedTempFile::new().expect("outside");
        std::fs::write(outside.path(), b"x").expect("write");
        let linked = digest_of(b"x");
        std::os::unix::fs::symlink(outside.path(), dir.path().join(name_of(&linked)))
            .expect("link");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert!(store.open_blob(&linked).is_none());

        let writable = digest_of(b"w");
        let path = dir.path().join(name_of(&writable));
        std::fs::write(&path, b"w").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        assert!(store.open_blob(&writable).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777))
            .expect("chmod");
        assert!(FolderBlobStore::new(dir.path()).is_err());
    }
}

#[cfg(test)]
mod il2_private_dir_tests {
    use super::create_private_dir;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_new_folder_is_owner_only_and_a_wider_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let fresh = dir.path().join("layers");
        create_private_dir(&fresh).unwrap();
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);

        let wide = dir.path().join("wide");
        std::fs::create_dir(&wide).unwrap();
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755)).unwrap();
        let refused = create_private_dir(&wide).expect_err("a wider folder is refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::metadata(&wide).unwrap().permissions().mode() & 0o7777,
            0o755
        );
    }
}
