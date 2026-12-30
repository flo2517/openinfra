//! The names a node holds under write grants (ADR-068 Amendment 2), and what
//! was written under them. One journal per tenant key and lease,
//! `<root>/named/<tenant key>/<lease>.log`, a line per accepted name:
//! `<finalized height> <size> <blob id> <name>`. A line is on disk before the
//! write is acknowledged, and the day and total counts are what the lines add
//! up to, so a restart resets neither. A line stays when its blob is deleted.
//!
//! The names of one tenant key are bounded over all leases and the journals are
//! charged to its quota ([`Store`] keeps both counts). Day and total limits
//! count what a write takes on disk.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use thiserror::Error;

use crate::merkle::Hash;
use crate::store::{disk_bytes, Store, StoreError, TenantKey};
use crate::write::DAY_BLOCKS;

/// Books kept in memory before the idle ones are dropped.
const MAX_OPEN: usize = 16;

#[derive(Debug, Error)]
pub enum BookError {
    #[error("this name holds another blob")]
    Conflict,
    #[error("this name is being written")]
    Busy,
    #[error("the grant's limit for the day is reached")]
    DayLimit,
    #[error("the grant's total limit is reached")]
    TotalLimit,
    #[error("these bytes are held under no name of this lease")]
    Foreign,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("a journal of this node is damaged")]
    Damaged,
    #[error("storage input/output failed")]
    Io(#[from] io::Error),
}

/// What a journal records of one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub blob_id: Hash,
    pub size: u64,
    /// The finalized height at which the node first accepted the name.
    pub height: u64,
}

#[derive(Debug, Default)]
struct Book {
    entries: BTreeMap<String, Entry>,
    /// Writes under way, which count against the limits.
    pending: HashMap<String, Entry>,
    total: u64,
    /// The newest day written, and its bytes.
    day: u64,
    day_bytes: u64,
}

impl Book {
    fn add(&mut self, name: String, entry: Entry) {
        let day = entry.height / DAY_BLOCKS;
        if day > self.day {
            (self.day, self.day_bytes) = (day, 0);
        }
        let cost = disk_bytes(entry.size);
        if day == self.day {
            self.day_bytes = self.day_bytes.saturating_add(cost);
        }
        self.total = self.total.saturating_add(cost);
        self.entries.insert(name, entry);
    }
}

type Key = (TenantKey, u64);
type Shared = Arc<Mutex<Book>>;
/// A book's place: read from its journal by whoever first locks it, so that one
/// long journal holds up no other.
type Slot = Arc<Mutex<Option<Shared>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug)]
pub struct Books {
    store: Arc<Store>,
    open: Mutex<HashMap<Key, Slot>>,
}

/// What a write of a name may do.
#[derive(Debug)]
pub enum Claim {
    /// The name already holds these bytes, accepted at this height: nothing is
    /// counted again.
    Known(u64),
    /// A new name, whose bytes are reserved until it is recorded or dropped.
    New(Reservation),
}

/// The place of a write under way.
#[derive(Debug)]
pub struct Reservation {
    store: Arc<Store>,
    tenant: TenantKey,
    recorded: bool,
    book: Shared,
    path: PathBuf,
    name: String,
    entry: Entry,
}

impl Reservation {
    pub fn height(&self) -> u64 {
        self.entry.height
    }

    /// Writes the name down, on disk, before its bytes are put in place.
    pub fn record(mut self) -> Result<(), BookError> {
        let shared = Arc::clone(&self.book);
        let mut book = lock(&shared);
        let line = format!(
            "{} {} {} {}\n",
            self.entry.height,
            self.entry.size,
            hex::encode(self.entry.blob_id),
            self.name
        );
        let before = match fs::metadata(&self.path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        let after = before + line.len() as u64;
        self.store.grow_journal(&self.tenant, before, after)?;
        if let Err(error) = append(&self.path, &line) {
            self.store.shrink_journal(&self.tenant, before, after);
            return Err(error.into());
        }
        self.recorded = true;
        book.pending.remove(&self.name);
        book.add(self.name.clone(), self.entry);
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.recorded {
            lock(&self.book).pending.remove(&self.name);
            self.store.drop_name(&self.tenant);
        }
    }
}

fn append(path: &Path, line: &str) -> io::Result<()> {
    let directory = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory)?;
    let created = !path.exists();
    let mut options = fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let before = file.metadata()?.len();
    let written = file
        .write_all(line.as_bytes())
        .and_then(|()| file.sync_data());
    if let Err(error) = written {
        // A half-written line would damage the next one.
        let _ = file.set_len(before);
        return Err(error);
    }
    if created {
        fs::File::open(agent_core::keyfile::folder_of(path))?.sync_all()?;
    }
    Ok(())
}

fn parse(line: &str) -> Option<(String, Entry)> {
    let mut fields = line.splitn(4, ' ');
    let height = fields.next()?.parse().ok()?;
    let size = fields.next()?.parse().ok()?;
    let mut blob_id = Hash::default();
    hex::decode_to_slice(fields.next()?, &mut blob_id).ok()?;
    Some((
        fields.next()?.to_string(),
        Entry {
            blob_id,
            size,
            height,
        },
    ))
}

/// Calls `visit` with each journal below `root`: its tenant, the names in it
/// and its length. With `repair`, a last line cut short by a crash, which was
/// never acknowledged, is removed first.
pub(crate) fn scan(
    root: &Path,
    repair: bool,
    mut visit: impl FnMut(TenantKey, u64, u64),
) -> io::Result<()> {
    let tenants = match fs::read_dir(root.join("named")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for tenant in tenants {
        let tenant = tenant?;
        let mut key = TenantKey::default();
        let name = tenant.file_name();
        if name
            .to_str()
            .is_none_or(|name| hex::decode_to_slice(name, &mut key).is_err())
        {
            continue;
        }
        for entry in fs::read_dir(tenant.path())? {
            let path = entry?.path();
            if path.extension().is_none_or(|extension| extension != "log") {
                continue;
            }
            let journal = fs::read(&path)?;
            let whole = journal
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(0, |end| end + 1);
            if repair && whole < journal.len() {
                fs::OpenOptions::new()
                    .write(true)
                    .open(&path)?
                    .set_len(whole as u64)?;
            }
            let names = journal.iter().filter(|byte| **byte == b'\n').count();
            visit(key, names as u64, whole as u64);
        }
    }
    Ok(())
}

impl Books {
    /// The books of `store`, which has counted their journals.
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            open: Mutex::default(),
        }
    }

    fn path(&self, (tenant, lease): &Key) -> PathBuf {
        self.store
            .root()
            .join("named")
            .join(hex::encode(tenant))
            .join(format!("{lease}.log"))
    }

    fn read(&self, key: &Key) -> Result<Book, BookError> {
        let journal = match fs::read_to_string(self.path(key)) {
            Ok(journal) => journal,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.into()),
        };
        let mut book = Book::default();
        for line in journal.lines() {
            let (name, entry) = parse(line).ok_or(BookError::Damaged)?;
            book.add(name, entry);
        }
        Ok(book)
    }

    /// The book of `key`, read from its journal if it is not in memory.
    fn book(&self, key: Key) -> Result<Shared, BookError> {
        let slot = {
            let mut open = lock(&self.open);
            if open.len() >= MAX_OPEN && !open.contains_key(&key) {
                // Keep what someone holds: a slot being read, or a book with a
                // write under way.
                open.retain(|_, slot| {
                    Arc::strong_count(slot) > 1
                        || lock(slot)
                            .as_ref()
                            .is_some_and(|book| Arc::strong_count(book) > 1)
                });
            }
            Arc::clone(open.entry(key).or_default())
        };
        let mut slot = lock(&slot);
        if let Some(book) = slot.as_ref() {
            return Ok(Arc::clone(book));
        }
        let book = Arc::new(Mutex::new(self.read(&key)?));
        *slot = Some(Arc::clone(&book));
        Ok(book)
    }

    /// Claims `name` for a blob at the finalized `height`, within the limits of
    /// the grant: at most `max_day` bytes of disk in the height's day and
    /// `max_total` in all, counting the writes under way. `held` says that the
    /// tenant already has these bytes: a new name then needs another name of
    /// this lease to hold them, so that deleting a lease's names deletes
    /// nothing else of the tenant's.
    #[allow(clippy::too_many_arguments)]
    pub fn claim(
        &self,
        tenant: TenantKey,
        lease: u64,
        name: &str,
        blob_id: Hash,
        size: u64,
        height: u64,
        held: bool,
        (max_day, max_total): (u64, u64),
    ) -> Result<Claim, BookError> {
        let key = (tenant, lease);
        let shared = self.book(key)?;
        let mut book = lock(&shared);
        if let Some(known) = book.entries.get(name) {
            return if known.blob_id == blob_id && known.size == size {
                Ok(Claim::Known(known.height))
            } else {
                Err(BookError::Conflict)
            };
        }
        if let Some(under_way) = book.pending.get(name) {
            return Err(if under_way.blob_id == blob_id {
                BookError::Busy
            } else {
                BookError::Conflict
            });
        }
        if held
            && !book
                .entries
                .values()
                .chain(book.pending.values())
                .any(|entry| entry.blob_id == blob_id)
        {
            return Err(BookError::Foreign);
        }
        let day = height / DAY_BLOCKS;
        let waiting = |same_day: bool| {
            book.pending
                .values()
                .filter(|entry| !same_day || entry.height / DAY_BLOCKS == day)
                .fold(0u64, |sum, entry| {
                    sum.saturating_add(disk_bytes(entry.size))
                })
        };
        // A height behind the newest day written counts in that day.
        let written_today = if day > book.day { 0 } else { book.day_bytes };
        let cost = disk_bytes(size);
        if written_today
            .saturating_add(waiting(true))
            .saturating_add(cost)
            > max_day
        {
            return Err(BookError::DayLimit);
        }
        if book
            .total
            .saturating_add(waiting(false))
            .saturating_add(cost)
            > max_total
        {
            return Err(BookError::TotalLimit);
        }
        let entry = Entry {
            blob_id,
            size,
            height,
        };
        self.store.take_name(&tenant)?;
        book.pending.insert(name.to_string(), entry);
        drop(book);
        Ok(Claim::New(Reservation {
            store: Arc::clone(&self.store),
            tenant,
            recorded: false,
            book: shared,
            path: self.path(&key),
            name: name.to_string(),
            entry,
        }))
    }

    /// The names after `start_after` that begin with `prefix`, in byte order,
    /// at most `limit`, and whether more follow.
    pub fn list(
        &self,
        tenant: TenantKey,
        lease: u64,
        prefix: &str,
        start_after: &str,
        limit: usize,
    ) -> Result<(Vec<(String, Entry)>, bool), BookError> {
        let shared = self.book((tenant, lease))?;
        let book = lock(&shared);
        let from = if start_after < prefix {
            Bound::Included(prefix)
        } else {
            Bound::Excluded(start_after)
        };
        let mut names = book
            .entries
            .range::<str, _>((from, Bound::Unbounded))
            .take_while(|(name, _)| name.starts_with(prefix));
        let page = names
            .by_ref()
            .take(limit)
            .map(|(name, entry)| (name.clone(), *entry))
            .collect();
        Ok((page, names.next().is_some()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Limits;

    const TENANT: TenantKey = [1; 32];
    /// The disk a write of up to 4 KiB takes: its bytes and its two leaf caches.
    const C: u64 = 12288;
    /// A journal of up to 4 KiB.
    const J: u64 = 4096;
    const LIMITS: (u64, u64) = (2 * C - 1, 3 * C);

    fn open(root: &Path, quota: u64) -> Books {
        let limits = Limits {
            quota_bytes: 1 << 30,
            min_blob_bytes: 1,
            max_blob_bytes: 1 << 20,
            tenants: HashMap::from([(TENANT, quota)]),
            grant_keys: HashMap::new(),
        };
        Books::new(Store::open(root, limits).unwrap())
    }

    fn claim(books: &Books, name: &str, seed: u8, height: u64) -> Result<Claim, BookError> {
        books.claim(
            TENANT,
            7,
            name,
            [seed; 32],
            u64::from(seed),
            height,
            false,
            LIMITS,
        )
    }

    fn record(books: &Books, name: &str, seed: u8, height: u64) -> Result<(), BookError> {
        match claim(books, name, seed, height)? {
            Claim::New(place) => place.record(),
            Claim::Known(_) => Ok(()),
        }
    }

    /// A claim of a one-byte blob under `name` of `lease`.
    fn small(books: &Books, lease: u64, name: &str) -> Result<Claim, BookError> {
        books.claim(TENANT, lease, name, [1; 32], 1, 1, false, LIMITS)
    }

    #[test]
    fn the_counts_and_names_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let books = open(dir.path(), 1 << 20);
        record(&books, "a", 60, 10).unwrap();
        // Limits count the disk a write takes, not its bytes.
        assert!(matches!(
            claim(&books, "b", 41, 11),
            Err(BookError::DayLimit)
        ));
        // A crash in the middle of a line, which was never acknowledged.
        let journal = books.path(&(TENANT, 7));
        fs::OpenOptions::new()
            .append(true)
            .open(&journal)
            .unwrap()
            .write_all(b"12 4")
            .unwrap();

        let books = open(dir.path(), 1 << 20);
        assert!(matches!(claim(&books, "a", 60, 999), Ok(Claim::Known(10))));
        assert!(matches!(
            claim(&books, "a", 61, 999),
            Err(BookError::Conflict)
        ));
        assert!(matches!(
            claim(&books, "b", 41, 11),
            Err(BookError::DayLimit)
        ));
        // The next day has its own limit; the total goes on.
        record(&books, "b", 100, DAY_BLOCKS).unwrap();
        record(&books, "c", 90, 2 * DAY_BLOCKS).unwrap();
        assert!(matches!(
            claim(&books, "d", 1, 3 * DAY_BLOCKS),
            Err(BookError::TotalLimit)
        ));
        let books = open(dir.path(), 1 << 20);
        let (page, more) = books.list(TENANT, 7, "", "a", 1).unwrap();
        assert_eq!((page[0].0.as_str(), more), ("b", true));
    }

    #[test]
    fn a_write_under_way_holds_its_bytes_and_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let books = open(dir.path(), 1 << 20);
        let first = claim(&books, "a", 60, 1).unwrap();
        assert!(matches!(claim(&books, "a", 60, 1), Err(BookError::Busy)));
        assert!(matches!(
            claim(&books, "b", 60, 1),
            Err(BookError::DayLimit)
        ));
        drop(first);
        record(&books, "b", 60, 1).unwrap();
    }

    #[test]
    fn a_new_name_takes_no_bytes_the_lease_did_not_name() {
        let dir = tempfile::tempdir().unwrap();
        let books = open(dir.path(), 1 << 20);
        let held = |name, height| books.claim(TENANT, 7, name, [5; 32], 5, height, true, LIMITS);
        assert!(matches!(held("a", 1), Err(BookError::Foreign)));
        record(&books, "a", 5, 1).unwrap();
        assert!(matches!(held("b", DAY_BLOCKS), Ok(Claim::New(_))));
    }

    #[test]
    fn names_are_bounded_over_all_leases() {
        let dir = tempfile::tempdir().unwrap();
        // Two names: one for each KiB of the quota.
        let books = open(dir.path(), 2048);
        let first = small(&books, 1, "a").unwrap();
        let second = small(&books, 2, "a").unwrap();
        assert!(matches!(
            small(&books, 3, "a"),
            Err(BookError::Store(StoreError::TooManyNames))
        ));
        // A name that was not written down is given back.
        drop(first);
        drop(second);
        let Claim::New(place) = small(&books, 3, "a").unwrap() else {
            panic!("a new name")
        };
        // This quota has no room for a journal.
        assert!(matches!(
            place.record(),
            Err(BookError::Store(StoreError::TenantQuota))
        ));
        assert!(!books.path(&(TENANT, 3)).exists());
    }

    #[test]
    fn journals_are_charged_to_the_quota() {
        let dir = tempfile::tempdir().unwrap();
        // One block of the quota holds one journal.
        let books = open(dir.path(), J);
        for lease in 1..=2 {
            let Claim::New(place) = small(&books, lease, "a").unwrap() else {
                panic!("a new name")
            };
            assert_eq!(place.record().is_ok(), lease == 1);
        }
        assert_eq!(books.store.held_total(), J);
        // Counted again from the disk.
        assert_eq!(open(dir.path(), J).store.held_total(), J);
    }

    #[test]
    fn idle_books_leave_memory_and_come_back_from_their_journal() {
        let dir = tempfile::tempdir().unwrap();
        let books = open(dir.path(), 1 << 20);
        let under_way = small(&books, 1000, "p").unwrap();
        for lease in 0..3 * MAX_OPEN as u64 {
            let Claim::New(place) = small(&books, lease, "a").unwrap() else {
                panic!("a new name")
            };
            place.record().unwrap();
        }
        assert!(lock(&books.open).len() <= MAX_OPEN);
        assert!(matches!(small(&books, 0, "a"), Ok(Claim::Known(1))));
        // The one with a write under way stayed.
        assert!(matches!(small(&books, 1000, "p"), Err(BookError::Busy)));
        drop(under_way);
    }
}

/// A book file with a bare name has an empty parent. Creating it must sync the current folder.
#[cfg(test)]
mod bare_name_tests {
    use super::*;

    #[test]
    fn a_new_book_file_with_a_bare_name_is_appended_and_synced() {
        struct Removed(std::path::PathBuf);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let name = format!("book-bare-{}.log", std::process::id());
        let _cleanup = Removed(name.clone().into());
        append(Path::new(&name), "line\n").expect("appended and synced");
        assert_eq!(std::fs::read_to_string(&name).expect("read"), "line\n");
    }
}
