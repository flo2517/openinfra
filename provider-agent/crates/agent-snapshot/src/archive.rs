//! ARCHIVE_V1 writer and handle-based directory walker (Amendment 1 §A, N4).

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub const MAX_PATH: usize = 4096;
pub const MAX_LINK: usize = 4096;
/// Per-file bound (Amendment 1 §A) and the bound on one archive's memory use.
pub const MAX_FILE: u64 = 1 << 40;
pub const MAX_TOTAL: u64 = 1 << 32;
const MAX_MODE: u32 = 0o7777;
pub const ROOT_PATH: &[u8] = b".";

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("volume root is not a real directory")]
    RootNotDirectory,
    #[error("unsupported entry at {path}: {why}")]
    Unsupported { path: String, why: &'static str },
    #[error("path rejected: {0}")]
    PathRejected(String),
    #[error("symlink at {0} resolves outside the volume")]
    OutsideVolume(String),
    #[error("entry changed while archiving: {0}")]
    Changed(String),
    #[error("volume exceeds the archive limit")]
    TooLarge,
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File = 1,
    Dir = 2,
    Symlink = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: Vec<u8>,
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub data: Vec<u8>,
}

fn last_errno() -> io::Error {
    io::Error::last_os_error()
}

fn cvt(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 {
        Err(last_errno())
    } else {
        Ok(ret)
    }
}

fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

fn fstatat_nofollow(dirfd: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstatat(dirfd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(st)
}

fn openat_nofollow(dirfd: RawFd, name: &CStr, dir: bool) -> io::Result<OwnedFd> {
    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if dir {
        flags |= libc::O_DIRECTORY;
    }
    let fd = cvt(unsafe { libc::openat(dirfd, name.as_ptr(), flags) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Number of extended attributes; a filesystem without xattrs counts as zero.
fn xattr_count_fd(fd: RawFd) -> io::Result<usize> {
    let n = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0) };
    xattr_result(n)
}

/// Extended attributes of a symbolic link. The link is named through
/// `/proc/self/fd/<dirfd>`, which is a kernel link to the already-opened
/// directory, and the final component is not followed.
fn xattr_count_link(dirfd: RawFd, name: &CStr) -> io::Result<usize> {
    let path = format!("/proc/self/fd/{}/{}", dirfd, name.to_string_lossy());
    let c = CString::new(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let n = unsafe { libc::llistxattr(c.as_ptr(), std::ptr::null_mut(), 0) };
    xattr_result(n)
}

fn xattr_result(n: isize) -> io::Result<usize> {
    if n >= 0 {
        return Ok(n as usize);
    }
    let e = last_errno();
    match e.raw_os_error() {
        Some(libc::ENOTSUP) | Some(libc::ENODATA) => Ok(0),
        _ => Err(e),
    }
}

fn readlinkat(dirfd: RawFd, name: &CStr) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_LINK + 1];
    let n = cvt(unsafe {
        libc::readlinkat(
            dirfd,
            name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        ) as libc::c_int
    })?;
    let n = n as usize;
    if n > MAX_LINK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "link text too long",
        ));
    }
    buf.truncate(n);
    Ok(buf)
}

/// Names of the entries of the directory open at dirfd, without "." and "..".
/// The descriptor is duplicated, so dirfd stays usable.
fn list_dir(dirfd: RawFd) -> io::Result<Vec<Vec<u8>>> {
    let dup = cvt(unsafe { libc::dup(dirfd) })?;
    let dir = unsafe { libc::fdopendir(dup) };
    if dir.is_null() {
        let e = last_errno();
        unsafe { libc::close(dup) };
        return Err(e);
    }
    let mut names = Vec::new();
    loop {
        unsafe { *libc::__errno_location() = 0 };
        let ent = unsafe { libc::readdir(dir) };
        if ent.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    let err = last_errno();
    let raw = err.raw_os_error().unwrap_or(0);
    unsafe { libc::closedir(dir) };
    if raw != 0 {
        return Err(err);
    }
    Ok(names)
}

/// Lexical rule for a link (Amendment 1 §A, algorithm): the link stays inside
/// when the walk over its text never pops past the volume root.
fn link_stays_inside(rel: &[u8], target: &[u8]) -> bool {
    if target.is_empty() || target.len() > MAX_LINK || target[0] == b'/' || target.contains(&0) {
        return false;
    }
    if std::str::from_utf8(target).is_err() {
        return false;
    }
    let mut stack: Vec<&[u8]> = Vec::new();
    if let Some(pos) = rel.iter().rposition(|&b| b == b'/') {
        for seg in rel[..pos].split(|&b| b == b'/') {
            stack.push(seg);
        }
    }
    for seg in target.split(|&b| b == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => {
                if stack.pop().is_none() {
                    return false;
                }
            }
            _ => stack.push(seg),
        }
    }
    true
}

fn validate_path(p: &[u8]) -> Result<(), ArchiveError> {
    let bad = || ArchiveError::PathRejected(String::from_utf8_lossy(p).into_owned());
    if p.is_empty() || p.len() > MAX_PATH || p[0] == b'/' || p.contains(&0) || p.contains(&b'\\') {
        return Err(bad());
    }
    if std::str::from_utf8(p).is_err() {
        return Err(bad());
    }
    for seg in p.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." {
            return Err(bad());
        }
    }
    Ok(())
}

fn unsupported(path: &[u8], why: &'static str) -> ArchiveError {
    ArchiveError::Unsupported {
        path: String::from_utf8_lossy(path).into_owned(),
        why,
    }
}

/// Walks the directory open at dirfd. Every child is opened relative to its
/// parent with O_NOFOLLOW; its type is decided on the descriptor.
fn walk(
    dirfd: RawFd,
    prefix: &[u8],
    out: &mut Vec<Entry>,
    total: &mut u64,
) -> Result<(), ArchiveError> {
    for name in list_dir(dirfd)? {
        let mut path = prefix.to_vec();
        if !prefix.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&name);
        validate_path(&path)?;
        let cname = CString::new(name.clone())
            .map_err(|_| ArchiveError::PathRejected(String::from_utf8_lossy(&path).into_owned()))?;
        let st = fstatat_nofollow(dirfd, &cname)?;
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                let fd = openat_nofollow(dirfd, &cname, true)?;
                let fst = fstat(fd.as_raw_fd())?;
                if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                    || fst.st_mode & libc::S_IFMT != libc::S_IFDIR
                {
                    return Err(ArchiveError::Changed(
                        String::from_utf8_lossy(&path).into_owned(),
                    ));
                }
                if xattr_count_fd(fd.as_raw_fd())? > 0 {
                    return Err(unsupported(&path, "extended attributes"));
                }
                out.push(Entry {
                    path: path.clone(),
                    kind: Kind::Dir,
                    mode: fst.st_mode & MAX_MODE,
                    uid: fst.st_uid,
                    gid: fst.st_gid,
                    mtime: fst.st_mtime,
                    data: Vec::new(),
                });
                walk(fd.as_raw_fd(), &path, out, total)?;
            }
            libc::S_IFREG => {
                let fd = openat_nofollow(dirfd, &cname, false)?;
                let fst = fstat(fd.as_raw_fd())?;
                if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                    || fst.st_mode & libc::S_IFMT != libc::S_IFREG
                {
                    return Err(ArchiveError::Changed(
                        String::from_utf8_lossy(&path).into_owned(),
                    ));
                }
                if fst.st_nlink > 1 {
                    return Err(unsupported(&path, "hard link"));
                }
                if xattr_count_fd(fd.as_raw_fd())? > 0 {
                    return Err(unsupported(&path, "extended attributes"));
                }
                let mut data = Vec::new();
                File::from(fd).take(MAX_FILE + 1).read_to_end(&mut data)?;
                if data.len() as u64 > MAX_FILE {
                    return Err(ArchiveError::TooLarge);
                }
                *total += data.len() as u64;
                if *total > MAX_TOTAL {
                    return Err(ArchiveError::TooLarge);
                }
                out.push(Entry {
                    path,
                    kind: Kind::File,
                    mode: fst.st_mode & MAX_MODE,
                    uid: fst.st_uid,
                    gid: fst.st_gid,
                    mtime: fst.st_mtime,
                    data,
                });
            }
            libc::S_IFLNK => {
                let target = readlinkat(dirfd, &cname)?;
                if !link_stays_inside(&path, &target) {
                    return Err(ArchiveError::OutsideVolume(
                        String::from_utf8_lossy(&path).into_owned(),
                    ));
                }
                if xattr_count_link(dirfd, &cname)? > 0 {
                    return Err(unsupported(&path, "extended attributes"));
                }
                *total += target.len() as u64;
                out.push(Entry {
                    path,
                    kind: Kind::Symlink,
                    mode: st.st_mode & MAX_MODE,
                    uid: st.st_uid,
                    gid: st.st_gid,
                    mtime: st.st_mtime,
                    data: target,
                });
            }
            _ => return Err(unsupported(&path, "device, fifo or socket")),
        }
    }
    Ok(())
}

/// Archives the volume at root into an ARCHIVE_V1 stream. Root must be a real
/// directory (not a symlink, not a file). The result is sorted like the Go
/// writer: the root first, then every other path in byte order.
pub fn archive_directory(root: &Path) -> Result<Vec<u8>, ArchiveError> {
    let c =
        CString::new(root.as_os_str().as_bytes()).map_err(|_| ArchiveError::RootNotDirectory)?;
    let fd = cvt(unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })
    .map_err(|_| ArchiveError::RootNotDirectory)?;
    let root_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat(root_fd.as_raw_fd())?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(ArchiveError::RootNotDirectory);
    }
    if xattr_count_fd(root_fd.as_raw_fd())? > 0 {
        return Err(unsupported(ROOT_PATH, "extended attributes"));
    }
    let mut entries = Vec::new();
    let mut total = 0u64;
    walk(root_fd.as_raw_fd(), &[], &mut entries, &mut total)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut all = Vec::with_capacity(entries.len() + 1);
    all.push(Entry {
        path: ROOT_PATH.to_vec(),
        kind: Kind::Dir,
        mode: st.st_mode & MAX_MODE,
        uid: st.st_uid,
        gid: st.st_gid,
        mtime: st.st_mtime,
        data: Vec::new(),
    });
    all.extend(entries);
    encode(&all)
}

/// Writes the record stream for entries, which must already be in the order
/// of ARCHIVE_V1: the root first, then strictly increasing paths, every parent
/// an earlier directory.
pub fn encode(entries: &[Entry]) -> Result<Vec<u8>, ArchiveError> {
    use std::collections::HashSet;
    let mut out = Vec::new();
    let mut dirs: HashSet<Vec<u8>> = HashSet::new();
    for (i, e) in entries.iter().enumerate() {
        if i == 0 {
            if e.path != ROOT_PATH || e.kind != Kind::Dir || !e.data.is_empty() {
                return Err(ArchiveError::PathRejected("root record".into()));
            }
            dirs.insert(ROOT_PATH.to_vec());
        } else {
            validate_path(&e.path)?;
            if entries[i - 1].path >= e.path && i > 1 {
                return Err(ArchiveError::PathRejected(
                    "paths not strictly increasing".into(),
                ));
            }
            let parent = match e.path.iter().rposition(|&b| b == b'/') {
                Some(p) => e.path[..p].to_vec(),
                None => ROOT_PATH.to_vec(),
            };
            if !dirs.contains(&parent) {
                return Err(ArchiveError::PathRejected(
                    "parent is not an earlier directory".into(),
                ));
            }
            match e.kind {
                Kind::Dir => {
                    if !e.data.is_empty() {
                        return Err(ArchiveError::PathRejected("directory carries data".into()));
                    }
                    dirs.insert(e.path.clone());
                }
                Kind::Symlink => {
                    if !link_stays_inside(&e.path, &e.data) {
                        return Err(ArchiveError::OutsideVolume(
                            String::from_utf8_lossy(&e.path).into_owned(),
                        ));
                    }
                }
                Kind::File => {}
            }
        }
        if e.mode & !MAX_MODE != 0 {
            return Err(ArchiveError::PathRejected("mode out of range".into()));
        }
        out.extend_from_slice(&(e.path.len() as u16).to_le_bytes());
        out.extend_from_slice(&e.path);
        out.push(e.kind as u8);
        out.extend_from_slice(&e.mode.to_le_bytes());
        out.extend_from_slice(&e.uid.to_le_bytes());
        out.extend_from_slice(&e.gid.to_le_bytes());
        out.extend_from_slice(&e.mtime.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u64).to_le_bytes());
        out.extend_from_slice(&e.data);
    }
    out.extend_from_slice(&[0, 0]);
    Ok(out)
}
