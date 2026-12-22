//! Reading the files that decide who commands this node. Whoever can write one
//! can name a Portal, so such a file is read only when it is a regular file,
//! owned by the Agent's user or root, that neither its group nor others can
//! write.

use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum TrustedFileError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is not a regular file")]
    NotRegular { path: PathBuf },
    #[error(
        "{path} has mode {mode:04o}, so its group or others can write it. Fix it with \
         `chmod go-w {path}`"
    )]
    Writable { path: PathBuf, mode: u32 },
    #[error("{path} belongs to uid {owner}; it must belong to the Agent's user or to root")]
    Owner { path: PathBuf, owner: u32 },
    #[error("{path} is larger than {max_bytes} bytes")]
    TooLarge { path: PathBuf, max_bytes: u64 },
}

/// Reads at most `max_bytes` of a file only trusted accounts can write. The
/// checks run on the opened file, so the file checked is the file read.
pub fn read_trusted(path: &Path, max_bytes: u64) -> Result<String, TrustedFileError> {
    let io = |source| TrustedFileError::Io {
        path: path.to_path_buf(),
        source,
    };
    // Checked before opening too: opening a FIFO would block.
    require_trusted(path, &fs::metadata(path).map_err(io)?)?;
    let file = File::open(path).map_err(io)?;
    require_trusted(path, &file.metadata().map_err(io)?)?;
    let mut contents = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut contents)
        .map_err(io)?;
    if contents.len() as u64 > max_bytes {
        return Err(TrustedFileError::TooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok(contents)
}

fn require_trusted(path: &Path, metadata: &Metadata) -> Result<(), TrustedFileError> {
    if !metadata.is_file() {
        return Err(TrustedFileError::NotRegular {
            path: path.to_path_buf(),
        });
    }
    require_trusted_writers(path, metadata)
}

#[cfg(unix)]
fn require_trusted_writers(path: &Path, metadata: &Metadata) -> Result<(), TrustedFileError> {
    use std::os::unix::fs::MetadataExt;

    let mode = metadata.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(TrustedFileError::Writable {
            path: path.to_path_buf(),
            mode,
        });
    }
    // SAFETY: geteuid takes no argument, touches no memory and cannot fail.
    let own = unsafe { libc::geteuid() };
    if !trusted_owner(metadata.uid(), own) {
        return Err(TrustedFileError::Owner {
            path: path.to_path_buf(),
            owner: metadata.uid(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_trusted_writers(_: &Path, _: &Metadata) -> Result<(), TrustedFileError> {
    Ok(())
}

#[cfg(unix)]
fn trusted_owner(owner: u32, own: u32) -> bool {
    owner == own || owner == 0
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn file_with_mode(dir: &Path, mode: u32) -> PathBuf {
        let path = dir.join(format!("{mode:o}"));
        fs::write(&path, "content").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn files_only_the_owner_can_write_are_read() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o600, 0o400, 0o640, 0o644] {
            let path = file_with_mode(dir.path(), mode);
            assert_eq!(read_trusted(&path, 64).unwrap(), "content", "{mode:o}");
        }
    }

    #[test]
    fn files_another_account_can_write_are_refused_with_the_fix() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o620, 0o602, 0o664, 0o646, 0o666, 0o777] {
            let path = file_with_mode(dir.path(), mode);
            let message = read_trusted(&path, 64).unwrap_err().to_string();
            assert!(message.contains("chmod go-w"), "{mode:o}: {message}");
        }
    }

    #[test]
    fn only_the_agent_user_and_root_may_own_the_file() {
        assert!(trusted_owner(1000, 1000));
        assert!(trusted_owner(0, 1000));
        assert!(!trusted_owner(1001, 1000));
    }

    #[test]
    fn a_fifo_a_directory_and_an_oversized_file_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated string for the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        // Returns at once: a FIFO is never opened.
        for path in [fifo.as_path(), dir.path()] {
            assert!(matches!(
                read_trusted(path, 64),
                Err(TrustedFileError::NotRegular { .. })
            ));
        }
        let big = file_with_mode(dir.path(), 0o600);
        assert!(matches!(
            read_trusted(&big, 3),
            Err(TrustedFileError::TooLarge { .. })
        ));
    }
}
