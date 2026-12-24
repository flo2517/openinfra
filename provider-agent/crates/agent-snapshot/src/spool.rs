//! A file-backed return spool (ADR-057 Amendment 8). One signed entry per lease is held until a
//! mailbox takes it. A copy of each taken entry is kept in `sent/` for the mailbox's window, keyed
//! by lease and sequence, so it can be sent again. Each store writes a temporary file and renames
//! it into place, so a crash leaves the old entry or the new one, never a part of either.
//!
//! The entry carries the signed record and the sealed manifest, never the DEK, so the
//! directory holds no key. Files are created with owner-only permissions anyway.

use crate::driver::ReturnSpool;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

pub struct FileSpool {
    dir: PathBuf,
}

impl FileSpool {
    /// Opens the spool in `dir`, creating the directory and its `sent/` part when they do not exist.
    pub fn open(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir.join(SENT_DIR))
            .map_err(|e| format!("the return spool directory: {e}"))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn path(&self, lease_id: u64) -> PathBuf {
        self.dir.join(format!("lease-{lease_id}.entry"))
    }

    fn sent_dir(&self) -> PathBuf {
        self.dir.join(SENT_DIR)
    }

    fn sent_path(&self, lease_id: u64, sequence: u64) -> PathBuf {
        self.sent_dir()
            .join(format!("lease-{lease_id}-seq-{sequence}.entry"))
    }
}

/// The directory of the sent copies, inside the spool directory.
const SENT_DIR: &str = "sent";

/// A sent copy's file starts with the finalized head it was sent at, little-endian.
const SENT_HEAD_LEN: usize = 8;

fn read_sent_head(path: &Path) -> Result<u64, String> {
    use std::io::Read;
    let mut head = [0u8; SENT_HEAD_LEN];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .map_err(|e| e.to_string())?;
    Ok(u64::from_le_bytes(head))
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

fn remove_if_present(path: &Path, what: &str) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{what}: {e}")),
    }
}

impl ReturnSpool for FileSpool {
    fn leases(&self) -> Result<Vec<u64>, String> {
        let entries =
            fs::read_dir(&self.dir).map_err(|e| format!("the return spool directory: {e}"))?;
        let mut leases = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("the return spool directory: {e}"))?;
            let name = entry.file_name();
            let lease = name
                .to_string_lossy()
                .strip_prefix("lease-")
                .and_then(|rest| rest.strip_suffix(".entry"))
                .and_then(|id| id.parse::<u64>().ok());
            if let Some(lease) = lease {
                leases.push(lease);
            }
        }
        leases.sort_unstable();
        Ok(leases)
    }

    fn load(&self, lease_id: u64) -> Result<Option<Vec<u8>>, String> {
        match fs::read(self.path(lease_id)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("the held return entry for lease {lease_id}: {e}")),
        }
    }

    fn store(&self, lease_id: u64, entry: &[u8]) -> Result<(), String> {
        write_atomic(
            &self.path(lease_id),
            entry,
            &format!("the held return entry for lease {lease_id}"),
        )
    }

    fn clear(&self, lease_id: u64) -> Result<(), String> {
        remove_if_present(
            &self.path(lease_id),
            &format!("the held return entry for lease {lease_id}"),
        )
    }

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
            match read_sent_head(&entry.path()) {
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
            Ok(bytes) if bytes.len() >= SENT_HEAD_LEN => Ok(Some(bytes[SENT_HEAD_LEN..].to_vec())),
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
        let mut bytes = Vec::with_capacity(SENT_HEAD_LEN + entry.len());
        bytes.extend_from_slice(&sent_at.to_le_bytes());
        bytes.extend_from_slice(entry);
        write_atomic(
            &self.sent_path(lease_id, sequence),
            &bytes,
            &format!("the sent return entry for lease {lease_id} sequence {sequence}"),
        )
    }

    fn forget_sent(&self, lease_id: u64, sequence: u64) -> Result<(), String> {
        remove_if_present(
            &self.sent_path(lease_id, sequence),
            &format!("the sent return entry for lease {lease_id} sequence {sequence}"),
        )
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
            let path = std::env::temp_dir().join(format!(
                "openinfra-spool-{name}-{}-{nanos}",
                std::process::id()
            ));
            Dir(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_entry_is_held_per_lease_and_cleared_once_taken() {
        let dir = Dir::new("per-lease");
        let spool = FileSpool::open(&dir.0).unwrap();
        assert_eq!(spool.load(1).unwrap(), None);
        spool.store(1, b"entry one").unwrap();
        spool.store(2, b"entry two").unwrap();
        assert_eq!(spool.load(1).unwrap(), Some(b"entry one".to_vec()));
        assert_eq!(spool.load(2).unwrap(), Some(b"entry two".to_vec()));
        spool.clear(1).unwrap();
        assert_eq!(spool.load(1).unwrap(), None);
        assert_eq!(spool.load(2).unwrap(), Some(b"entry two".to_vec()));
    }

    #[test]
    fn a_held_entry_survives_reopening_the_spool() {
        // A restart opens the same directory: the entry the route never took is still there.
        let dir = Dir::new("reopen");
        FileSpool::open(&dir.0)
            .unwrap()
            .store(7, b"not yet taken")
            .unwrap();
        let reopened = FileSpool::open(&dir.0).unwrap();
        assert_eq!(reopened.load(7).unwrap(), Some(b"not yet taken".to_vec()));
    }

    #[test]
    fn a_store_replaces_the_held_entry_and_leaves_no_temporary_file() {
        let dir = Dir::new("replace");
        let spool = FileSpool::open(&dir.0).unwrap();
        spool.store(3, b"first").unwrap();
        spool.store(3, b"second").unwrap();
        assert_eq!(spool.load(3).unwrap(), Some(b"second".to_vec()));
        let names: Vec<String> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().unwrap().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["lease-3.entry".to_owned()]);
    }

    #[test]
    fn a_sent_copy_survives_reopening_and_is_listed_until_forgotten() {
        let dir = Dir::new("sent");
        let spool = FileSpool::open(&dir.0).unwrap();
        spool.store_sent(4, 9, 100, b"taken once").unwrap();
        spool.store_sent(4, 10, 101, b"taken again").unwrap();
        // A sent copy is not a held entry: the lease is not listed as held.
        assert!(spool.leases().unwrap().is_empty());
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
    fn the_held_leases_are_listed_and_temporary_files_are_not() {
        let dir = Dir::new("listing");
        let spool = FileSpool::open(&dir.0).unwrap();
        spool.store(9, b"nine").unwrap();
        spool.store(2, b"two").unwrap();
        fs::write(dir.0.join("lease-5.entry.tmp"), b"half written").unwrap();
        fs::write(dir.0.join("notes.txt"), b"not an entry").unwrap();
        assert_eq!(spool.leases().unwrap(), vec![2, 9]);
    }

    #[test]
    fn clearing_an_entry_that_is_not_held_is_not_an_error() {
        let dir = Dir::new("clear-missing");
        let spool = FileSpool::open(&dir.0).unwrap();
        spool.clear(9).unwrap();
    }
}
