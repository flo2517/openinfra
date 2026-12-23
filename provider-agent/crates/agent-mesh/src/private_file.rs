//! A file only its owner reads, replaced whole or not at all. The mesh keeps
//! pre-shared keys and provider addresses in such files.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Neither the group nor anyone else may have access to secrets.
pub(crate) fn require_private(metadata: &fs::Metadata, what: &str) -> io::Result<()> {
    if metadata.permissions().mode() & 0o077 == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{what} is accessible to other users"),
        ))
    }
}

/// Writes `bytes` to `path`, mode 0600, through a file renamed into place.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let staging = path.with_extension("new");
    let _ = fs::remove_file(&staging);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&staging, path)?;
    match path.parent() {
        Some(directory) => File::open(directory)?.sync_all(),
        None => Ok(()),
    }
}
