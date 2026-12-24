//! Private key files: created owner-only, and refused on load when the group
//! or anyone else has any access to them.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeyFileError {
    #[error(
        "private key file {path} has mode {mode:04o}, so users other than its owner can access \
         it. Restrict it with `chmod 600 {path}` and start again. If someone else may have read \
         it, replace the key."
    )]
    Exposed { path: String, mode: u32 },
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[cfg(unix)]
fn require_owner_only(path: &Path, metadata: &fs::Metadata) -> Result<(), KeyFileError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 == 0 {
        Ok(())
    } else {
        Err(KeyFileError::Exposed {
            path: path.display().to_string(),
            mode,
        })
    }
}

#[cfg(not(unix))]
fn require_owner_only(_path: &Path, _metadata: &fs::Metadata) -> Result<(), KeyFileError> {
    Ok(())
}

/// Checks the mode of a key file without reading it.
pub fn check_private_key(path: &Path) -> Result<(), KeyFileError> {
    require_owner_only(path, &fs::metadata(path)?)
}

/// Reads a private key file. The mode is taken from the opened file, so the
/// file that is checked is the file that is read.
pub fn read_private_key(path: &Path) -> Result<Vec<u8>, KeyFileError> {
    let mut file = File::open(path)?;
    require_owner_only(path, &file.metadata()?)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Creates a private key file with mode 0600. An existing file is never
/// overwritten. The file and its directory are on disk when this returns: a
/// key that the chain is about to take must survive a power cut.
pub fn write_private_key(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    sync_directory_of(path)
}

/// Flushes the directory entry of `path`, after a file was created or renamed
/// there.
#[cfg(unix)]
pub fn sync_directory_of(path: &Path) -> io::Result<()> {
    File::open(folder_of(path))?.sync_all()
}

/// The folder that holds `path`: its parent, or the current folder when `path` is a bare file name. A bare
/// name has an empty parent, and opening an empty path fails with "No such file or directory".
pub fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

#[cfg(not(unix))]
pub fn sync_directory_of(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Creates the directory, or tightens an existing one, so that only its owner
/// can enter it (0700). It fails when the mode cannot be changed: the caller
/// is about to keep private data there.
#[cfg(unix)]
pub fn ensure_private_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    if fs::metadata(path)?.permissions().mode() & 0o7777 == 0o700 {
        return Ok(());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
pub fn ensure_private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn key_with_mode(directory: &Path, mode: u32) -> std::path::PathBuf {
        let path = directory.join(format!("{mode:o}.key"));
        write_private_key(&path, b"secret").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn owner_only_modes_are_read() {
        let directory = tempfile::tempdir().unwrap();
        for mode in [0o600, 0o400, 0o700] {
            let path = key_with_mode(directory.path(), mode);
            assert_eq!(read_private_key(&path).unwrap(), b"secret", "{mode:o}");
            check_private_key(&path).unwrap();
        }
    }

    #[test]
    fn any_group_or_other_access_is_refused_with_the_fix() {
        let directory = tempfile::tempdir().unwrap();
        for mode in [0o640, 0o620, 0o610, 0o604, 0o602, 0o644, 0o660, 0o666] {
            let path = key_with_mode(directory.path(), mode);
            for result in [read_private_key(&path).map(drop), check_private_key(&path)] {
                let message = result.expect_err("refused").to_string();
                assert!(message.contains(&format!("mode {mode:04o}")), "{message}");
                assert!(
                    message.contains(&format!("chmod 600 {}", path.display())),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn a_link_is_judged_by_the_file_it_points_to() {
        let directory = tempfile::tempdir().unwrap();
        let target = key_with_mode(directory.path(), 0o644);
        let link = directory.path().join("link.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            read_private_key(&link),
            Err(KeyFileError::Exposed { mode: 0o644, .. })
        ));
    }

    #[test]
    fn a_private_directory_is_created_or_tightened() {
        let base = tempfile::tempdir().unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;

        let created = base.path().join("parent/state");
        ensure_private_directory(&created).unwrap();
        assert_eq!(mode(&created), 0o700);

        for before in [0o755, 0o770, 0o2775, 0o600] {
            fs::set_permissions(&created, fs::Permissions::from_mode(before)).unwrap();
            ensure_private_directory(&created).unwrap();
            assert_eq!(mode(&created), 0o700, "from {before:o}");
        }

        let file = base.path().join("file");
        fs::write(&file, b"kept").unwrap();
        assert!(ensure_private_directory(&file.join("state")).is_err());
    }
}
