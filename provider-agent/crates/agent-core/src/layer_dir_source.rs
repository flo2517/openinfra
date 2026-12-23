//! ADR-077: a directory of layer blobs as a [`LayerSource`]. This is the first source, for
//! tests and local mirrors; the real one is decentralized storage, read with the tenant's
//! grant. The directory's content is not trusted: a blob is named only by the 64 lowercase
//! hex digits of its digest, a symlink or a non-file is never opened, and the bytes are
//! checked against the digest by the layer fetch while they stream (`LayerFetchError::Mismatch`).

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::layer_fetch::LayerSource;

/// Environment key: the directory of blobs. Unset means no source, and the switch refuses to start.
pub const SOURCE_DIR_ENV: &str = "OPENINFRA_AGENT_IMAGE_LAYERS_SOURCE_DIR";

/// A directory of layer blobs, each named by the hex digits of its `sha256:` digest.
#[derive(Debug, Clone)]
pub struct DirLayerSource {
    root: PathBuf,
}

impl DirLayerSource {
    /// Checks that `root` is a real directory (not a symlink), then uses it as the source.
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        let meta = fs::symlink_metadata(&root)?;
        if !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("image layers source {} is not a directory", root.display()),
            ));
        }
        Ok(Self { root })
    }

    /// The file a digest names, or `None` when the digest is not `sha256:<64 lowercase hex>`.
    fn path_for(&self, digest: &str) -> Option<PathBuf> {
        let hex = digest.strip_prefix("sha256:")?;
        let strict = hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        strict.then(|| self.root.join(hex))
    }

    /// The directory this source reads from.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl LayerSource for DirLayerSource {
    fn open(&self, digest: &str) -> io::Result<Option<Box<dyn Read + Send>>> {
        let Some(path) = self.path_for(digest) else {
            return Ok(None);
        };
        // Look before opening: a symlink or a directory under the digest's name is not a blob.
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !meta.file_type().is_file() {
            return Ok(None);
        }
        let file = File::open(&path)?;
        // Check again on the open file, so a swap between the look and the open is caught.
        let opened = file.metadata()?;
        if !opened.file_type().is_file() {
            return Ok(None);
        }
        // LS2: the blob must be owned by the Agent's user or root, and neither its group nor
        // others may write it, the same rule as the trusted files that name Portals.
        require_trusted_blob(&path, &opened)?;
        Ok(Some(Box::new(file)))
    }
}

/// Refuses a blob that someone other than the Agent's user or root could have written.
#[cfg(unix)]
fn require_trusted_blob(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let mode = metadata.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "layer blob {} has mode {mode:04o}, so its group or others can write it",
                path.display()
            ),
        ));
    }
    // SAFETY: geteuid takes no argument, touches no memory and cannot fail.
    let own = unsafe { libc::geteuid() };
    if metadata.uid() != own && metadata.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "layer blob {} belongs to uid {}, not to the Agent's user or root",
                path.display(),
                metadata.uid()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_trusted_blob(_: &Path, _: &fs::Metadata) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: char) -> String {
        format!("sha256:{}", byte.to_string().repeat(64))
    }

    #[test]
    fn a_blob_named_by_its_digest_is_read() {
        let dir = tempfile::tempdir().expect("dir");
        let name = "a".repeat(64);
        fs::write(dir.path().join(&name), b"layer bytes").expect("write");
        let source = DirLayerSource::new(dir.path()).expect("source");
        let mut reader = source.open(&digest('a')).expect("open").expect("held");
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).expect("read");
        assert_eq!(bytes, b"layer bytes");
    }

    #[test]
    fn a_digest_that_is_not_strict_is_not_looked_up() {
        let dir = tempfile::tempdir().expect("dir");
        let source = DirLayerSource::new(dir.path()).expect("source");
        for bad in [
            "sha256:../../etc/passwd".to_string(),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "a".repeat(63)),
            format!("md5:{}", "a".repeat(64)),
            "a".repeat(64),
        ] {
            assert!(source.open(&bad).expect("open").is_none(), "{bad}");
        }
    }

    #[test]
    fn a_missing_blob_is_not_held() {
        let dir = tempfile::tempdir().expect("dir");
        let source = DirLayerSource::new(dir.path()).expect("source");
        assert!(source.open(&digest('b')).expect("open").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_under_the_digest_name_is_never_followed() {
        let dir = tempfile::tempdir().expect("dir");
        let outside = tempfile::NamedTempFile::new().expect("outside");
        fs::write(outside.path(), b"secret").expect("write");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("c".repeat(64))).expect("link");
        let source = DirLayerSource::new(dir.path()).expect("source");
        assert!(source.open(&digest('c')).expect("open").is_none());
    }

    #[test]
    fn a_directory_under_the_digest_name_is_not_a_blob() {
        let dir = tempfile::tempdir().expect("dir");
        fs::create_dir(dir.path().join("d".repeat(64))).expect("mkdir");
        let source = DirLayerSource::new(dir.path()).expect("source");
        assert!(source.open(&digest('d')).expect("open").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_blob_that_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("e".repeat(64));
        fs::write(&path, b"layer bytes").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("chmod");
        let source = DirLayerSource::new(dir.path()).expect("source");
        let error = source.open(&digest('e')).err().expect("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(source.open(&digest('e')).expect("open").is_some());
    }

    #[test]
    fn the_source_root_must_be_a_directory() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"x").expect("write");
        assert!(DirLayerSource::new(&file).is_err());
        assert!(DirLayerSource::new(dir.path().join("missing")).is_err());
    }
}
