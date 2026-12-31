//! A file-backed spool of sent return entries (ADR-057 Amendment 8). Each sent entry is kept until
//! its mailbox window closes, keyed by lease and sequence, so the mailboxes can be given it again.
//! Each file starts with the finalized head it was sent at, little-endian, then the entry. A store
//! writes a temporary file and renames it into place, so a crash leaves the old file or the new
//! one, never a part of either.
//!
//! The entry carries the signed record and the sealed manifest, never the DEK, so the directory
//! holds no key. Files are created with owner-only permissions anyway.

use crate::driver::ReturnSpool;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

/// The directory of the sent entries, inside the spool directory.
const SENT_DIR: &str = "sent";

/// A sent entry's file starts with the finalized head it was sent at, little-endian.
const HEAD_LEN: usize = 8;

pub struct FileSpool {
    dir: PathBuf,
}

impl FileSpool {
    /// Opens the spool in `dir`, creating the directory when it does not exist.
    pub fn open(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir.join(SENT_DIR))
            .map_err(|e| format!("the return spool directory: {e}"))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn sent_dir(&self) -> PathBuf {
        self.dir.join(SENT_DIR)
    }

    fn sent_path(&self, lease_id: u64, sequence: u64) -> PathBuf {
        self.sent_dir()
            .join(format!("lease-{lease_id}-seq-{sequence}.entry"))
    }
}

/// Writes `bytes` to `path` through a temporary file, renamed into place once synced, and syncs
/// the directory that holds it. `what` names the entry in the error.
fn write_atomic(path: &Path, bytes: &[u8], what: &str) -> Result<(), String> {
    let tmp = path.with_extension("entry.tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| format!("{what}: {e}"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("{what}: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("{what}: {e}"))?;
    // The rename itself is durable only once the directory is synced.
    #[cfg(unix)]
    {
        let dir = path.parent().unwrap_or(Path::new("."));
        fs::File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("{what}: {e}"))?;
    }
    Ok(())
}

fn read_head(path: &Path) -> Result<u64, String> {
    let mut head = [0u8; HEAD_LEN];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .map_err(|e| e.to_string())?;
    Ok(u64::from_le_bytes(head))
}

impl ReturnSpool for FileSpool {
    fn sent(&self) -> Result<Vec<(u64, u64, u64)>, String> {
        let entries =
            fs::read_dir(self.sent_dir()).map_err(|e| format!("the sent return entries: {e}"))?;
        let mut sent = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("the sent return entries: {e}"))?;
            let name = entry.file_name();
            let key = name
                .to_string_lossy()
                .strip_prefix("lease-")
                .and_then(|rest| rest.strip_suffix(".entry"))
                .and_then(|rest| rest.split_once("-seq-"))
                .and_then(|(lease, sequence)| {
                    Some((lease.parse::<u64>().ok()?, sequence.parse::<u64>().ok()?))
                });
            let Some((lease, sequence)) = key else {
                continue;
            };
            match read_head(&entry.path()) {
                Ok(sent_at) => sent.push((lease, sequence, sent_at)),
                Err(e) => {
                    tracing::warn!(lease, sequence, error = %e, "a sent return entry has no readable head; it is not listed")
                }
            }
        }
        sent.sort_unstable();
        Ok(sent)
    }

    fn load_sent(&self, lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
        match fs::read(self.sent_path(lease_id, sequence)) {
            Ok(bytes) if bytes.len() >= HEAD_LEN => Ok(Some(bytes[HEAD_LEN..].to_vec())),
            Ok(_) => Err(format!(
                "the sent return entry for lease {lease_id} sequence {sequence} is too short"
            )),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(
                "the sent return entry for lease {lease_id} sequence {sequence}: {e}"
            )),
        }
    }

    fn store_sent(
        &self,
        lease_id: u64,
        sequence: u64,
        sent_at: u64,
        entry: &[u8],
    ) -> Result<(), String> {
        let mut bytes = Vec::with_capacity(HEAD_LEN + entry.len());
        bytes.extend_from_slice(&sent_at.to_le_bytes());
        bytes.extend_from_slice(entry);
        write_atomic(
            &self.sent_path(lease_id, sequence),
            &bytes,
            &format!("the sent return entry for lease {lease_id} sequence {sequence}"),
        )
    }

    fn forget_sent(&self, lease_id: u64, sequence: u64) -> Result<(), String> {
        match fs::remove_file(self.sent_path(lease_id, sequence)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!(
                "the sent return entry for lease {lease_id} sequence {sequence}: {e}"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A fresh directory for one test, removed at the end of the test.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            Dir(std::env::temp_dir().join(format!(
                "openinfra-spool-{name}-{}-{nanos}",
                std::process::id()
            )))
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_sent_entry_survives_reopening_with_its_head_and_is_listed_until_forgotten() {
        let dir = Dir::new("sent");
        let spool = FileSpool::open(&dir.0).unwrap();
        spool.store_sent(4, 9, 100, b"taken once").unwrap();
        spool.store_sent(4, 10, 101, b"taken again").unwrap();
        let reopened = FileSpool::open(&dir.0).unwrap();
        assert_eq!(reopened.sent().unwrap(), vec![(4, 9, 100), (4, 10, 101)]);
        assert_eq!(
            reopened.load_sent(4, 9).unwrap(),
            Some(b"taken once".to_vec())
        );
        reopened.forget_sent(4, 9).unwrap();
        reopened.forget_sent(4, 9).unwrap();
        assert_eq!(reopened.load_sent(4, 9).unwrap(), None);
        assert_eq!(reopened.sent().unwrap(), vec![(4, 10, 101)]);
    }

    #[test]
    fn a_store_replaces_the_entry_and_leaves_no_temporary_file() {
        let dir = Dir::new("replace");
        let spool = FileSpool::open(&dir.0).unwrap();
        spool.store_sent(3, 1, 5, b"first").unwrap();
        spool.store_sent(3, 1, 5, b"second").unwrap();
        assert_eq!(spool.load_sent(3, 1).unwrap(), Some(b"second".to_vec()));
        let names: Vec<String> = fs::read_dir(dir.0.join(SENT_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["lease-3-seq-1.entry".to_owned()]);
    }

    #[test]
    fn temporary_and_foreign_files_are_not_listed_as_entries() {
        let dir = Dir::new("listing");
        let spool = FileSpool::open(&dir.0).unwrap();
        spool.store_sent(9, 1, 100, b"nine").unwrap();
        spool.store_sent(2, 2, 101, b"two").unwrap();
        // A file a store left half written, and files with other names: none of them is an entry,
        // even though each starts with a valid head.
        let head = 7u64.to_le_bytes();
        let sent_dir = dir.0.join(SENT_DIR);
        for name in [
            "lease-5-seq-1.entry.tmp",
            "lease-5-seq-1.entry.bak",
            "lease-5-seq-1.txt",
            "notes.txt",
        ] {
            let mut bytes = head.to_vec();
            bytes.extend_from_slice(b"not an entry");
            fs::write(sent_dir.join(name), bytes).unwrap();
        }
        assert_eq!(spool.sent().unwrap(), vec![(2, 2, 101), (9, 1, 100)]);
    }

    #[test]
    fn a_file_without_a_head_is_not_listed() {
        let dir = Dir::new("headless");
        let spool = FileSpool::open(&dir.0).unwrap();
        fs::write(dir.0.join(SENT_DIR).join("lease-2-seq-2.entry"), b"x").unwrap();
        assert!(spool.sent().unwrap().is_empty());
    }
}
