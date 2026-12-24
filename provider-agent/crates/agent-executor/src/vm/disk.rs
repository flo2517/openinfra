//! Checks on a VM's disk image before its copy is booted (see `create_after_tap`).
//!
//! A tenant's image is read by the hypervisor as a qcow2 file. A qcow2 header can name a
//! backing file or an external data file on the host, so both are refused before the copy.
//! The virtual size must fit the disk limit, which bounds how far the copy can grow.

use crate::ExecutorError;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// The largest virtual disk a VM may have, in bytes. A qcow2 copy never grows past its
/// virtual size, so this bounds the space one VM can take on the host.
pub const MAX_VM_DISK_BYTES: u64 = 20 * 1024 * 1024 * 1024;

const QCOW2_MAGIC: &[u8; 4] = b"QFI\xfb";
/// Header bytes this check reads: up to the incompatible-features field of version 3.
const HEADER_LEN: usize = 80;
const INCOMPATIBLE_EXTERNAL_DATA_FILE: u64 = 1 << 1;

/// Reads a qcow2 header and returns the image's virtual size. Refuses anything else: a file
/// without the qcow2 magic, a backing file, an external data file, or encryption.
pub fn qcow2_virtual_size(path: &Path) -> Result<u64, ExecutorError> {
    let mut header = [0u8; HEADER_LEN];
    let read = File::open(path)
        .and_then(|mut file| file.read(&mut header))
        .map_err(|error| ExecutorError::Engine(format!("reading the VM image header: {error}")))?;
    if read < HEADER_LEN {
        return Err(ExecutorError::InvalidRequest(
            "the VM image is not a qcow2 file: its header is too short".to_string(),
        ));
    }
    virtual_size_from_header(&header)
}

fn virtual_size_from_header(header: &[u8; HEADER_LEN]) -> Result<u64, ExecutorError> {
    let refuse =
        |reason: &str| ExecutorError::InvalidRequest(format!("the VM image is refused: {reason}"));
    if &header[0..4] != QCOW2_MAGIC {
        return Err(refuse("it is not a qcow2 file"));
    }
    let version = u32::from_be_bytes(header[4..8].try_into().expect("4 bytes"));
    if version != 2 && version != 3 {
        return Err(refuse("its qcow2 version is not 2 or 3"));
    }
    let backing_file_offset = u64::from_be_bytes(header[8..16].try_into().expect("8 bytes"));
    let backing_file_size = u32::from_be_bytes(header[16..20].try_into().expect("4 bytes"));
    if backing_file_offset != 0 || backing_file_size != 0 {
        return Err(refuse("it names a backing file"));
    }
    let crypt_method = u32::from_be_bytes(header[32..36].try_into().expect("4 bytes"));
    if crypt_method != 0 {
        return Err(refuse("it is encrypted"));
    }
    let size = u64::from_be_bytes(header[24..32].try_into().expect("8 bytes"));
    if version == 3 {
        let incompatible = u64::from_be_bytes(header[72..80].try_into().expect("8 bytes"));
        if incompatible & INCOMPATIBLE_EXTERNAL_DATA_FILE != 0 {
            return Err(refuse("it names an external data file"));
        }
    }
    if size > MAX_VM_DISK_BYTES {
        return Err(ExecutorError::InvalidRequest(format!(
            "the VM image's virtual size, {size} bytes, is above the {MAX_VM_DISK_BYTES}-byte disk limit"
        )));
    }
    Ok(size)
}

/// Copies `source` to a new `destination`. An existing file there is never overwritten, so a
/// planted link or a leftover copy is refused rather than followed.
pub fn copy_new(source: &Path, destination: &Path) -> std::io::Result<u64> {
    copy_new_for(source, destination, None, 0o600)
}

/// Copies `source` to a new file at `destination`, which must not exist. The file is opened
/// without following a link and, when `owner` is given, handed to that account and mode
/// through its descriptor (fchown, fchmod) before any byte is written. A path is never
/// changed after it is opened, so a link swapped in later cannot redirect the hand-off.
pub fn copy_new_for(
    source: &Path,
    destination: &Path,
    owner: Option<(u32, u32)>,
    mode: u32,
) -> std::io::Result<u64> {
    let mut from = File::open(source)?;
    let mut to = create_new_no_follow(destination)?;
    if let Some((uid, gid)) = owner {
        hand_over_fd(&to, uid, gid, mode)?;
    }
    let copied = std::io::copy(&mut from, &mut to)?;
    to.flush()?;
    Ok(copied)
}

/// Creates `path` (which must not exist) without following a link in its last component.
pub fn create_new_no_follow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// fchown and fchmod on an open file or folder: the hand-off by descriptor (VH10).
pub fn hand_over_fd(file: &File, uid: u32, gid: u32, mode: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd as _;
    let fd = file.as_raw_fd();
    // SAFETY: fd is an open descriptor owned by `file`, which outlives both calls.
    if unsafe { libc::fchown(fd, uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(version: u32, size: u64) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(QCOW2_MAGIC);
        header[4..8].copy_from_slice(&version.to_be_bytes());
        header[24..32].copy_from_slice(&size.to_be_bytes());
        header
    }

    #[test]
    fn a_plain_qcow2_header_gives_its_virtual_size() {
        assert_eq!(
            virtual_size_from_header(&header(3, 1 << 30)).expect("accepted"),
            1 << 30
        );
        assert_eq!(
            virtual_size_from_header(&header(2, 1 << 20)).expect("accepted"),
            1 << 20
        );
    }

    #[test]
    fn a_file_without_the_qcow2_magic_is_refused() {
        let mut raw = header(3, 1 << 30);
        raw[0] = b'X';
        assert!(virtual_size_from_header(&raw).is_err());
    }

    #[test]
    fn a_backing_file_is_refused() {
        let mut backed = header(3, 1 << 30);
        backed[8..16].copy_from_slice(&4096u64.to_be_bytes());
        backed[16..20].copy_from_slice(&10u32.to_be_bytes());
        assert!(virtual_size_from_header(&backed).is_err());
    }

    #[test]
    fn an_external_data_file_is_refused() {
        let mut external = header(3, 1 << 30);
        external[72..80].copy_from_slice(&INCOMPATIBLE_EXTERNAL_DATA_FILE.to_be_bytes());
        assert!(virtual_size_from_header(&external).is_err());
    }

    #[test]
    fn encryption_and_an_unknown_version_are_refused() {
        let mut encrypted = header(3, 1 << 30);
        encrypted[32..36].copy_from_slice(&1u32.to_be_bytes());
        assert!(virtual_size_from_header(&encrypted).is_err());
        assert!(virtual_size_from_header(&header(9, 1 << 30)).is_err());
    }

    #[test]
    fn a_virtual_size_above_the_limit_is_refused() {
        assert!(virtual_size_from_header(&header(3, MAX_VM_DISK_BYTES + 1)).is_err());
        assert!(virtual_size_from_header(&header(3, MAX_VM_DISK_BYTES)).is_ok());
    }

    #[test]
    fn copy_new_never_overwrites_an_existing_file() {
        let directory = tempfile::tempdir().expect("dir");
        let source = directory.path().join("source.qcow2");
        let destination = directory.path().join("copy.qcow2");
        std::fs::write(&source, b"image").expect("source");
        std::fs::write(&destination, b"leftover").expect("leftover");
        assert!(copy_new(&source, &destination).is_err());
        assert_eq!(std::fs::read(&destination).expect("read"), b"leftover");
        std::fs::remove_file(&destination).expect("remove");
        assert_eq!(copy_new(&source, &destination).expect("copy"), 5);
    }
}
