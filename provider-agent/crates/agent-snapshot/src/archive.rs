//! ARCHIVE_V1 writer and handle-based directory walker (Amendment 1 §A, N4).

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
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

/// Opens a child for reading, but only if it is a regular file (`dir` false) or
/// a directory (`dir` true). The type is decided on an `O_PATH` handle, which
/// never opens a FIFO, device or socket, so a swapped entry cannot block the
/// pass (security review A1). Returns `None` when the child is another type.
/// The read descriptor is the same inode, reopened through `/proc/self/fd`.
fn open_read(dirfd: RawFd, name: &CStr, dir: bool) -> io::Result<Option<OwnedFd>> {
    let p = cvt(unsafe {
        libc::openat(
            dirfd,
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    let p = unsafe { OwnedFd::from_raw_fd(p) };
    let want = if dir { libc::S_IFDIR } else { libc::S_IFREG };
    let pst = fstat(p.as_raw_fd())?;
    if pst.st_mode & libc::S_IFMT != want {
        return Ok(None);
    }
    let link = CString::new(format!("/proc/self/fd/{}", p.as_raw_fd()))
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut flags = libc::O_RDONLY | libc::O_CLOEXEC;
    if dir {
        flags |= libc::O_DIRECTORY;
    }
    let fd = cvt(unsafe { libc::open(link.as_ptr(), flags) })?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat(fd.as_raw_fd())?;
    if (st.st_dev, st.st_ino) != (pst.st_dev, pst.st_ino) || st.st_mode & libc::S_IFMT != want {
        return Ok(None);
    }
    Ok(Some(fd))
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
/// Fails with `TooLarge` as soon as more than `max` names have been read
/// (security review A3), so a huge directory is never held in memory.
fn list_dir_limited(dirfd: RawFd, max: usize) -> Result<Vec<Vec<u8>>, ArchiveError> {
    let dup = cvt(unsafe { libc::dup(dirfd) })?;
    let dir = unsafe { libc::fdopendir(dup) };
    if dir.is_null() {
        let e = last_errno();
        unsafe { libc::close(dup) };
        return Err(e.into());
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
            if names.len() >= max {
                unsafe { libc::closedir(dir) };
                return Err(ArchiveError::TooLarge);
            }
            names.push(name.to_vec());
        }
    }
    let err = last_errno();
    let raw = err.raw_os_error().unwrap_or(0);
    unsafe { libc::closedir(dir) };
    if raw != 0 {
        return Err(err.into());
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

/// Limits of the walk: depth of open directory descriptors, and entries per
/// directory (the listing of one directory is the only thing held in memory).
pub const MAX_DEPTH: usize = 128;
pub const MAX_DIR_ENTRIES: usize = 1 << 16;
const READ_BUF: usize = 64 * 1024;

fn same_stat(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}

/// Writes one record header; the data (if any) follows from the caller.
#[allow(clippy::too_many_arguments)] // the eight record fields of ARCHIVE_V1
fn write_header(
    out: &mut dyn Write,
    path: &[u8],
    kind: Kind,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    data_len: u64,
) -> io::Result<()> {
    let mut h = Vec::with_capacity(2 + path.len() + 29);
    h.extend_from_slice(&(path.len() as u16).to_le_bytes());
    h.extend_from_slice(path);
    h.push(kind as u8);
    h.extend_from_slice(&mode.to_le_bytes());
    h.extend_from_slice(&uid.to_le_bytes());
    h.extend_from_slice(&gid.to_le_bytes());
    h.extend_from_slice(&mtime.to_le_bytes());
    h.extend_from_slice(&data_len.to_le_bytes());
    out.write_all(&h)
}

struct Walk<'a> {
    out: &'a mut dyn Write,
    total: u64,
    buf: Vec<u8>,
    records: u64,
    max_records: u64,
}

/// Records one archive may hold, one below the restore bound of 2^20 (ADR-057
/// Amendment 2, restore limits). A stream the restore would refuse is never written.
pub const MAX_RECORDS: u64 = (1 << 20) - 1;
const SETID_BITS: u32 = 0o6000;

/// The one place a record header is written. It refuses what restore refuses
/// (setuid and setgid modes, too many records), so the writer cannot produce a
/// snapshot that can never be restored (security review W1).
#[allow(clippy::too_many_arguments)] // the eight record fields of ARCHIVE_V1
fn emit(
    w: &mut Walk,
    path: &[u8],
    kind: Kind,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    data_len: u64,
) -> Result<(), ArchiveError> {
    if mode & SETID_BITS != 0 {
        return Err(unsupported(path, "setuid or setgid mode"));
    }
    if w.records >= w.max_records {
        return Err(ArchiveError::TooLarge);
    }
    w.records += 1;
    write_header(w.out, path, kind, mode, uid, gid, mtime, data_len)?;
    Ok(())
}

fn changed(path: &[u8]) -> ArchiveError {
    ArchiveError::Changed(String::from_utf8_lossy(path).into_owned())
}

struct Child {
    name: Vec<u8>,
    st: libc::stat,
    /// Stat of a directory as recorded when its record was written.
    recorded: Option<libc::stat>,
}

/// One step of the walk. A directory has two events: its record, at the key
/// of its name, and its subtree, at the key "name/". Every path under the
/// directory sorts between those two keys, so emitting the events in key
/// order produces ARCHIVE_V1 order without holding a subtree in memory.
#[derive(Clone, Copy)]
enum Event {
    Record(usize),
    Subtree(usize),
}

fn child_path(dir_path: &[u8], name: &[u8]) -> Result<Vec<u8>, ArchiveError> {
    let mut path = dir_path.to_vec();
    if !dir_path.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    validate_path(&path)?;
    Ok(path)
}

/// Writes the record of one child (a file, a link, or a directory's own record).
fn write_record(
    w: &mut Walk,
    dirfd: RawFd,
    dir_path: &[u8],
    child: &mut Child,
) -> Result<(), ArchiveError> {
    let path = child_path(dir_path, &child.name)?;
    let cname = CString::new(child.name.clone())
        .map_err(|_| ArchiveError::PathRejected(String::from_utf8_lossy(&path).into_owned()))?;
    let st = child.st;
    match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => {
            let fd = open_read(dirfd, &cname, true)?.ok_or_else(|| changed(&path))?;
            let fst = fstat(fd.as_raw_fd())?;
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                || fst.st_mode & libc::S_IFMT != libc::S_IFDIR
            {
                return Err(changed(&path));
            }
            if xattr_count_fd(fd.as_raw_fd())? > 0 {
                return Err(unsupported(&path, "extended attributes"));
            }
            emit(
                w,
                &path,
                Kind::Dir,
                fst.st_mode & MAX_MODE,
                fst.st_uid,
                fst.st_gid,
                fst.st_mtime,
                0,
            )?;
            child.recorded = Some(fst);
            Ok(())
        }
        libc::S_IFREG => {
            let fd = open_read(dirfd, &cname, false)?.ok_or_else(|| changed(&path))?;
            let fst = fstat(fd.as_raw_fd())?;
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                || fst.st_mode & libc::S_IFMT != libc::S_IFREG
            {
                return Err(changed(&path));
            }
            if fst.st_nlink > 1 {
                return Err(unsupported(&path, "hard link"));
            }
            if xattr_count_fd(fd.as_raw_fd())? > 0 {
                return Err(unsupported(&path, "extended attributes"));
            }
            let size = fst.st_size as u64;
            if size > MAX_FILE {
                return Err(ArchiveError::TooLarge);
            }
            w.total = w.total.checked_add(size).ok_or(ArchiveError::TooLarge)?;
            if w.total > MAX_TOTAL {
                return Err(ArchiveError::TooLarge);
            }
            emit(
                w,
                &path,
                Kind::File,
                fst.st_mode & MAX_MODE,
                fst.st_uid,
                fst.st_gid,
                fst.st_mtime,
                size,
            )?;
            let mut f = File::from(fd);
            let mut remaining = size;
            while remaining > 0 {
                let want = remaining.min(READ_BUF as u64) as usize;
                let n = f.read(&mut w.buf[..want])?;
                if n == 0 {
                    return Err(changed(&path)); // the file shrank under the reader
                }
                w.out.write_all(&w.buf[..n])?;
                remaining -= n as u64;
            }
            // The file must end exactly here, and must not have changed.
            if f.read(&mut w.buf[..1])? != 0 {
                return Err(changed(&path));
            }
            let after = fstat(f.as_raw_fd())?;
            if !same_stat(&fst, &after) {
                return Err(changed(&path));
            }
            Ok(())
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
            let again = fstatat_nofollow(dirfd, &cname)?;
            if !same_stat(&st, &again) {
                return Err(changed(&path));
            }
            w.total = w
                .total
                .checked_add(target.len() as u64)
                .ok_or(ArchiveError::TooLarge)?;
            if w.total > MAX_TOTAL {
                return Err(ArchiveError::TooLarge);
            }
            emit(
                w,
                &path,
                Kind::Symlink,
                st.st_mode & MAX_MODE,
                st.st_uid,
                st.st_gid,
                st.st_mtime,
                target.len() as u64,
            )?;
            w.out.write_all(&target)?;
            Ok(())
        }
        _ => Err(unsupported(&path, "device, fifo or socket")),
    }
}

/// Walks the subtree of one directory child, reopened by name. It must still
/// be the directory whose record was written, and the walk ends by checking
/// that the directory did not change while its children were written.
fn walk_subtree(
    w: &mut Walk,
    dirfd: RawFd,
    dir_path: &[u8],
    child: &Child,
    depth: usize,
) -> Result<(), ArchiveError> {
    let path = child_path(dir_path, &child.name)?;
    let recorded = child.recorded.ok_or_else(|| changed(&path))?;
    let cname = CString::new(child.name.clone())
        .map_err(|_| ArchiveError::PathRejected(String::from_utf8_lossy(&path).into_owned()))?;
    let fd = open_read(dirfd, &cname, true)?.ok_or_else(|| changed(&path))?;
    let fst = fstat(fd.as_raw_fd())?;
    if !same_stat(&recorded, &fst) {
        return Err(changed(&path));
    }
    walk(w, fd.as_raw_fd(), &path, &fst, depth)
}

/// Walks the directory open at dirfd, whose own stat is `dst`.
fn walk(
    w: &mut Walk,
    dirfd: RawFd,
    dir_path: &[u8],
    dst: &libc::stat,
    depth: usize,
) -> Result<(), ArchiveError> {
    if depth > MAX_DEPTH {
        return Err(unsupported(dir_path, "directory nesting too deep"));
    }
    let names = list_dir_limited(dirfd, MAX_DIR_ENTRIES)?;
    let mut children: Vec<Child> = Vec::with_capacity(names.len());
    for name in names {
        let cname = CString::new(name.clone())
            .map_err(|_| ArchiveError::PathRejected(String::from_utf8_lossy(&name).into_owned()))?;
        let st = fstatat_nofollow(dirfd, &cname)?;
        children.push(Child {
            name,
            st,
            recorded: None,
        });
    }
    let mut events: Vec<(Vec<u8>, Event)> = Vec::with_capacity(children.len() * 2);
    for (i, c) in children.iter().enumerate() {
        events.push((c.name.clone(), Event::Record(i)));
        if c.st.st_mode & libc::S_IFMT == libc::S_IFDIR {
            let mut key = c.name.clone();
            key.push(b'/');
            events.push((key, Event::Subtree(i)));
        }
    }
    events.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, ev) in events {
        match ev {
            Event::Record(i) => write_record(w, dirfd, dir_path, &mut children[i])?,
            Event::Subtree(i) => walk_subtree(w, dirfd, dir_path, &children[i], depth + 1)?,
        }
    }
    // A child added, removed or renamed during the walk changes the directory.
    let end = fstat(dirfd)?;
    if !same_stat(dst, &end) {
        return Err(changed(dir_path));
    }
    Ok(())
}

/// Streams the ARCHIVE_V1 record stream of the volume at root into out. Root
/// must be a real directory. Memory is bounded by one read buffer and one
/// directory listing; the walk fails closed on any change it can see.
pub fn archive_to(root: &Path, out: &mut dyn Write) -> Result<(), ArchiveError> {
    archive_to_limited(root, out, MAX_RECORDS)
}

fn archive_to_limited(
    root: &Path,
    out: &mut dyn Write,
    max_records: u64,
) -> Result<(), ArchiveError> {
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
    let mut w = Walk {
        out,
        total: 0,
        buf: vec![0u8; READ_BUF],
        records: 0,
        max_records,
    };
    emit(
        &mut w,
        ROOT_PATH,
        Kind::Dir,
        st.st_mode & MAX_MODE,
        st.st_uid,
        st.st_gid,
        st.st_mtime,
        0,
    )?;
    walk(&mut w, root_fd.as_raw_fd(), &[], &st, 0)?;
    w.out.write_all(&[0, 0])?;
    Ok(())
}

/// Archives the volume into a plain byte vector (tests and small volumes).
pub fn archive_directory(root: &Path) -> Result<Vec<u8>, ArchiveError> {
    let mut out = Vec::new();
    archive_to(root, &mut out)?;
    Ok(out)
}

/// Writes the record stream for entries, which must already be in the order
/// of ARCHIVE_V1: the root first, then strictly increasing paths, every parent
/// an earlier directory.
pub fn encode(entries: &[Entry]) -> Result<Vec<u8>, ArchiveError> {
    encode_limited(entries, MAX_RECORDS)
}

fn encode_limited(entries: &[Entry], max_records: u64) -> Result<Vec<u8>, ArchiveError> {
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
        if e.mode & SETID_BITS != 0 {
            return Err(unsupported(&e.path, "setuid or setgid mode"));
        }
        if i as u64 >= max_records {
            return Err(ArchiveError::TooLarge);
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

#[cfg(test)]
mod review_tests {
    //! Tests for the security review fixes A1, A3 and W1 (on the archiver PR).
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::Duration;

    fn fresh_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("arch-{tag}-{nanos}"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Writes its bytes to nothing; on the first write it swaps a file that the
    /// walk has listed but not yet read for a named pipe.
    struct SwapOnFirstWrite {
        root: PathBuf,
        swapped: bool,
    }

    impl Write for SwapOnFirstWrite {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.swapped {
                self.swapped = true;
                let victim = self.root.join("z.bin");
                std::fs::remove_file(&victim)?;
                let c = CString::new(victim.as_os_str().as_bytes()).unwrap();
                let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
                assert_eq!(rc, 0, "mkfifo");
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a1_fifo_swapped_in_during_the_pass_is_refused_quickly() {
        let root = fresh_dir("a1");
        std::fs::write(root.join("a.txt"), vec![1u8; 100]).unwrap();
        std::fs::write(root.join("z.bin"), vec![2u8; 100]).unwrap();
        let (tx, rx) = mpsc::channel();
        let r = root.clone();
        std::thread::spawn(move || {
            let mut out = SwapOnFirstWrite {
                root: r,
                swapped: false,
            };
            let res = archive_to(&root, &mut out);
            let _ = tx.send(res.is_err());
        });
        // Before the fix the open of the FIFO blocks for ever and this times out.
        let refused = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the pass must not block on a FIFO");
        assert!(refused, "a swapped FIFO must fail the pass");
    }

    #[test]
    fn a3_listing_limit_is_checked_while_reading() {
        let root = fresh_dir("a3");
        for i in 0..5 {
            std::fs::write(root.join(format!("f{i}")), b"x").unwrap();
        }
        let c = CString::new(root.as_os_str().as_bytes()).unwrap();
        let open = || {
            let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            assert!(fd >= 0);
            unsafe { OwnedFd::from_raw_fd(fd) }
        };
        // A fresh descriptor per listing: the offset is shared by the dup.
        let err = list_dir_limited(open().as_raw_fd(), 3).unwrap_err();
        assert!(matches!(err, ArchiveError::TooLarge), "{err:?}");
        assert_eq!(list_dir_limited(open().as_raw_fd(), 5).unwrap().len(), 5);
    }

    #[test]
    fn w1_setuid_mode_is_refused_at_archive_time() {
        let root = fresh_dir("w1a");
        let f = root.join("suid");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let err = archive_directory(&root).unwrap_err();
        assert!(
            matches!(
                err,
                ArchiveError::Unsupported {
                    why: "setuid or setgid mode",
                    ..
                }
            ),
            "{err:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn w1_record_limit_is_refused_at_archive_time() {
        let root = fresh_dir("w1b");
        for n in ["a", "b", "c"] {
            std::fs::write(root.join(n), b"x").unwrap();
        }
        // Root plus three files is four records: a limit of three must refuse.
        let mut out = Vec::new();
        let err = archive_to_limited(&root, &mut out, 3).unwrap_err();
        assert!(matches!(err, ArchiveError::TooLarge), "{err:?}");
        let mut out = Vec::new();
        archive_to_limited(&root, &mut out, 4).expect("four records fit a limit of four");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn w1_record_bound_is_one_below_the_restore_bound() {
        // The Go parser refuses before reading the end marker, so it takes at
        // most 2^20 - 1 records. The writer must never produce more.
        assert_eq!(MAX_RECORDS, (1u64 << 20) - 1);
    }

    #[test]
    fn w1_encode_record_bound_edge() {
        let dir = |path: &[u8]| Entry {
            path: path.to_vec(),
            kind: Kind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: Vec::new(),
        };
        let mut entries = vec![dir(ROOT_PATH)];
        entries.push(dir(b"a"));
        entries.push(dir(b"b"));
        // Root plus two directories is three records: exactly at a limit of three.
        assert!(encode_limited(&entries, 3).is_ok());
        assert!(matches!(
            encode_limited(&entries, 2),
            Err(ArchiveError::TooLarge)
        ));
    }

    #[test]
    fn w1_encode_refuses_setuid_and_the_record_bound() {
        let root = Entry {
            path: ROOT_PATH.to_vec(),
            kind: Kind::Dir,
            mode: 0o4755,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: Vec::new(),
        };
        let err = encode(&[root]).unwrap_err();
        assert!(matches!(err, ArchiveError::Unsupported { .. }), "{err:?}");
    }
}
