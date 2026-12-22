//! Where the helper listens, and what it checks before it does.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{chown, DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use tokio::net::{UnixListener, UnixSocket};

const DIRECTORY_MODE: u32 = 0o750;
const SOCKET_MODE: u32 = 0o660;

/// Listens on `path` for `group`. The directory must belong to `owner` (root,
/// for the helper) and be writable by nobody else, or someone else could put
/// their own socket in its place. Mode and group are set before listening, so
/// nothing connects under looser ones.
pub fn listen(path: &Path, owner: u32, group: u32) -> io::Result<UnixListener> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| refused("the socket path has no directory"))?;
    create_directory(directory, group)?;
    let found = fs::symlink_metadata(directory)?;
    if !found.is_dir() || found.uid() != owner || found.mode() & 0o022 != 0 {
        return Err(refused(
            "the socket directory is not a directory only its owner can write to",
        ));
    }
    // What a previous run left.
    match fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => return Err(refused("something other than a socket is in the way")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let socket = UnixSocket::new_stream()?;
    socket.bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_MODE))?;
    chown(path, None, Some(group))?;
    socket.listen(64)
}

/// Creates the socket's own directory if it is missing, for `group` to enter.
fn create_directory(directory: &Path, group: u32) -> io::Result<()> {
    if let Some(above) = directory.parent() {
        fs::create_dir_all(above)?;
    }
    match DirBuilder::new().mode(DIRECTORY_MODE).create(directory) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
        Ok(()) => {
            chown(directory, None, Some(group))?;
            // Whatever the umask took away.
            fs::set_permissions(directory, fs::Permissions::from_mode(DIRECTORY_MODE))
        }
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    /// The uid and gid the tests run as.
    fn own(dir: &Path) -> (u32, u32) {
        let found = fs::metadata(dir).unwrap();
        (found.uid(), found.gid())
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    #[tokio::test]
    async fn the_socket_is_for_its_group_in_a_directory_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = own(dir.path());
        let path = dir.path().join("run/mesh.sock");
        let first = listen(&path, uid, gid).unwrap();
        assert_eq!(mode(&dir.path().join("run")), 0o750);
        assert_eq!(mode(&path), 0o660);
        UnixStream::connect(&path).await.unwrap();
        // A restart takes over the path it left.
        drop(first);
        let _second = listen(&path, uid, gid).unwrap();
        UnixStream::connect(&path).await.unwrap();
    }

    #[tokio::test]
    async fn a_directory_others_control_or_another_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = own(dir.path());
        let kind = |result: io::Result<UnixListener>| result.err().map(|e| e.kind());
        let denied = Some(io::ErrorKind::PermissionDenied);

        let path = dir.path().join("mesh.sock");
        assert_eq!(kind(listen(&path, uid + 1, gid)), denied);
        for loose in [0o770, 0o707] {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(loose)).unwrap();
            assert_eq!(kind(listen(&path, uid, gid)), denied);
        }
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path, b"not a socket").unwrap();
        assert_eq!(kind(listen(&path, uid, gid)), denied);
        assert_eq!(fs::read(&path).unwrap(), b"not a socket");

        std::os::unix::fs::symlink(dir.path(), dir.path().join("link")).unwrap();
        assert_eq!(
            kind(listen(&dir.path().join("link/other.sock"), uid, gid)),
            denied
        );
    }
}
