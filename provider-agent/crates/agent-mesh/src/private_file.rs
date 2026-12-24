//! A file only its owner reads, replaced whole or not at all. The mesh keeps
//! pre-shared keys and provider addresses in such files.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Neither the group nor anyone else may have access to secrets.
pub fn require_private(metadata: &fs::Metadata, what: &str) -> io::Result<()> {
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
    // A bare file name has an empty parent, which opens as ENOENT: the current folder is the parent.
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    File::open(directory)?.sync_all()
}

/// A file with a bare name has an empty parent. Replacing it must sync the current folder.
#[cfg(test)]
mod bare_name_tests {
    use super::*;

    #[test]
    fn a_file_with_a_bare_name_is_replaced_and_its_folder_synced() {
        struct Removed(std::path::PathBuf);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let name = format!("private-bare-{}.key", std::process::id());
        let _cleanup = Removed(name.clone().into());
        replace(Path::new(&name), b"x").expect("replaced and synced");
        assert_eq!(std::fs::read(&name).expect("read"), b"x");
    }
}
