//! ADR-077 FN7: the blob store the lease mirror serves from, over the verified blob folder.
//!
//! The fetch writes a blob only after its digest matched, so the folder holds verified bytes.
//! This store answers only for a regular file under the digest's name, owned by the Agent's
//! user or root and not writable by others (the rule of LS2), opened without following links.
//! Which lease may read a digest, and whether that lease is live, are decided in the serve
//! path, not here: the store has no lease in its trait.

use std::path::{Path, PathBuf};

use crate::layer_dir_source::{require_trusted_entry, DirLayerSource};
use crate::lease_layers::Digest;
use crate::lease_mirror::BlobStore;

/// The blob folder the mirror serves from.
#[derive(Debug, Clone)]
pub struct FolderBlobStore {
    root: PathBuf,
}

impl FolderBlobStore {
    /// Checks the folder with the same rule as the layer source (a real directory, owned and
    /// not writable by others), then uses it as the store's folder.
    pub fn new(root: impl Into<PathBuf>) -> std::io::Result<Self> {
        let source = DirLayerSource::new(root)?;
        Ok(Self {
            root: source.root().to_path_buf(),
        })
    }

    /// The folder this store serves from.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl BlobStore for FolderBlobStore {
    fn blob_path(&self, digest: &Digest) -> Option<PathBuf> {
        let hex = digest.as_str().strip_prefix("sha256:")?;
        let path = self.root.join(hex);
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() {
            return None;
        }
        require_trusted_entry(&path, &meta).ok()?;
        Some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: char) -> Digest {
        Digest::parse(&format!("sha256:{}", byte.to_string().repeat(64))).expect("digest")
    }

    #[test]
    fn a_verified_blob_under_its_digest_name_is_served() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("a".repeat(64)), b"layer").expect("write");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert_eq!(
            store.blob_path(&digest('a')),
            Some(dir.path().join("a".repeat(64)))
        );
    }

    #[test]
    fn a_missing_blob_is_not_served() {
        let dir = tempfile::tempdir().expect("dir");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert_eq!(store.blob_path(&digest('b')), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_a_writable_blob_is_not_served() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let outside = tempfile::NamedTempFile::new().expect("outside");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("c".repeat(64))).expect("link");
        let store = FolderBlobStore::new(dir.path()).expect("store");
        assert_eq!(store.blob_path(&digest('c')), None);

        let path = dir.path().join("d".repeat(64));
        std::fs::write(&path, b"layer").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        assert_eq!(store.blob_path(&digest('d')), None);
    }

    #[test]
    fn a_folder_that_others_can_write_is_refused() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().expect("dir");
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777))
                .expect("chmod");
            assert!(FolderBlobStore::new(dir.path()).is_err());
        }
    }
}
