//! The names a node holds under write grants (ADR-068 Amendment 2), and what
//! was written under them. One journal per tenant key and lease,
//! `<root>/named/<tenant key>/<lease>.log`, a line per accepted name:
//! `<finalized height> <size> <blob id> <name>`. A line is on disk before the
//! write is acknowledged, and the day and total counts are what the lines add
//! up to, so a restart resets neither. A line stays when its blob is deleted.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use thiserror::Error;

use crate::merkle::Hash;
use crate::store::TenantKey;
use crate::write::DAY_BLOCKS;

/// Names of one tenant and lease: a bound on what a journal can grow to.
pub const MAX_NAMES: usize = 1_000_000;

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
    #[error("this lease holds too many names")]
    TooMany,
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
        if day == self.day {
            self.day_bytes = self.day_bytes.saturating_add(entry.size);
        }
        self.total = self.total.saturating_add(entry.size);
        self.entries.insert(name, entry);
    }
}

type Key = (TenantKey, u64);
type Shared = Arc<Mutex<Book>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug)]
pub struct Books {
    root: PathBuf,
    open: Mutex<HashMap<Key, Shared>>,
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
    book: Shared,
    path: PathBuf,
    name: String,
    entry: Entry,
}

impl Reservation {
    pub fn height(&self) -> u64 {
        self.entry.height
    }

    /// Writes the name down, on disk, before it counts.
    pub fn record(self) -> Result<(), BookError> {
        let mut book = lock(&self.book);
        append(&self.path, &self.name, &self.entry)?;
        book.pending.remove(&self.name);
        book.add(self.name.clone(), self.entry);
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        lock(&self.book).pending.remove(&self.name);
    }
}

fn append(path: &PathBuf, name: &str, entry: &Entry) -> io::Result<()> {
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
    let line = format!(
        "{} {} {} {name}\n",
        entry.height,
        entry.size,
        hex::encode(entry.blob_id)
    );
    let written = file
        .write_all(line.as_bytes())
        .and_then(|()| file.sync_data());
    if let Err(error) = written {
        // A half-written line would damage the next one.
        let _ = file.set_len(before);
        return Err(error);
    }
    if created {
        fs::File::open(directory)?.sync_all()?;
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

impl Books {
    /// The books of the store at `root`.
    pub fn new(root: PathBuf) -> Self {
        Self {
            root: root.join("named"),
            open: Mutex::default(),
        }
    }

    fn path(&self, (tenant, lease): &Key) -> PathBuf {
        self.root
            .join(hex::encode(tenant))
            .join(format!("{lease}.log"))
    }

    /// The book of `key`, read from its journal the first time. One is kept in
    /// memory only once it holds or is about to hold a name.
    fn book(&self, key: Key, keep_empty: bool) -> Result<Shared, BookError> {
        let mut open = lock(&self.open);
        if let Some(book) = open.get(&key) {
            return Ok(Arc::clone(book));
        }
        let path = self.path(&key);
        let journal = match fs::read_to_string(&path) {
            Ok(journal) => journal,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.into()),
        };
        // A last line cut short by a crash was never acknowledged.
        let whole = journal.rfind('\n').map_or(0, |end| end + 1);
        if whole < journal.len() {
            fs::OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_len(whole as u64)?;
        }
        let mut book = Book::default();
        for line in journal[..whole].lines() {
            let (name, entry) = parse(line).ok_or(BookError::Damaged)?;
            book.add(name, entry);
        }
        let empty = book.entries.is_empty();
        let book = Arc::new(Mutex::new(book));
        if keep_empty || !empty {
            open.insert(key, Arc::clone(&book));
        }
        Ok(book)
    }

    /// Claims `name` for a blob at the finalized `height`, within the limits of
    /// the grant: at most `max_day` bytes in the height's day and `max_total`
    /// in all, counting the writes under way.
    #[allow(clippy::too_many_arguments)]
    pub fn claim(
        &self,
        tenant: TenantKey,
        lease: u64,
        name: &str,
        blob_id: Hash,
        size: u64,
        height: u64,
        (max_day, max_total): (u64, u64),
    ) -> Result<Claim, BookError> {
        let key = (tenant, lease);
        let shared = self.book(key, true)?;
        let mut book = lock(&shared);
        if let Some(held) = book.entries.get(name) {
            return if held.blob_id == blob_id && held.size == size {
                Ok(Claim::Known(held.height))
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
        if book.entries.len() + book.pending.len() >= MAX_NAMES {
            return Err(BookError::TooMany);
        }
        let day = height / DAY_BLOCKS;
        let waiting = |same_day: bool| {
            book.pending
                .values()
                .filter(|entry| !same_day || entry.height / DAY_BLOCKS == day)
                .fold(0u64, |sum, entry| sum.saturating_add(entry.size))
        };
        // A height behind the newest day written counts in that day.
        let written_today = if day > book.day { 0 } else { book.day_bytes };
        if written_today
            .saturating_add(waiting(true))
            .saturating_add(size)
            > max_day
        {
            return Err(BookError::DayLimit);
        }
        if book
            .total
            .saturating_add(waiting(false))
            .saturating_add(size)
            > max_total
        {
            return Err(BookError::TotalLimit);
        }
        let entry = Entry {
            blob_id,
            size,
            height,
        };
        book.pending.insert(name.to_string(), entry);
        drop(book);
        Ok(Claim::New(Reservation {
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
        let shared = self.book((tenant, lease), false)?;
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

    const LIMITS: (u64, u64) = (100, 250);

    fn claim(books: &Books, name: &str, size: u64, height: u64) -> Result<Claim, BookError> {
        books.claim([1; 32], 7, name, [size as u8; 32], size, height, LIMITS)
    }

    fn record(books: &Books, name: &str, size: u64, height: u64) -> Result<(), BookError> {
        match claim(books, name, size, height)? {
            Claim::New(place) => place.record(),
            Claim::Known(_) => Ok(()),
        }
    }

    #[test]
    fn the_counts_and_names_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let books = Books::new(dir.path().to_path_buf());
        record(&books, "a", 60, 10).unwrap();
        assert!(matches!(
            claim(&books, "b", 41, 11),
            Err(BookError::DayLimit)
        ));
        // A crash in the middle of a line, which was never acknowledged.
        let journal = books.path(&([1; 32], 7));
        fs::OpenOptions::new()
            .append(true)
            .open(&journal)
            .unwrap()
            .write_all(b"12 4")
            .unwrap();

        let books = Books::new(dir.path().to_path_buf());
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
        let books = Books::new(dir.path().to_path_buf());
        let (page, more) = books.list([1; 32], 7, "", "a", 1).unwrap();
        assert_eq!((page[0].0.as_str(), more), ("b", true));
    }

    #[test]
    fn a_write_under_way_holds_its_bytes_and_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let books = Books::new(dir.path().to_path_buf());
        let first = claim(&books, "a", 60, 1).unwrap();
        assert!(matches!(claim(&books, "a", 60, 1), Err(BookError::Busy)));
        assert!(matches!(
            claim(&books, "b", 60, 1),
            Err(BookError::DayLimit)
        ));
        drop(first);
        record(&books, "b", 60, 1).unwrap();
    }
}
