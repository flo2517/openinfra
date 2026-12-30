//! Blobs on disk (ADR-068 §2): `<root>/blobs/<tenant key>/<blob id>`, both in
//! hex. The file system is the index; there is no database. `<blob id>.leaves`
//! beside a blob caches its leaf hashes and is rebuilt from the blob.
//! `<blob id>.challenge` caches the hashes of its 4 KiB challenge leaves
//! (ADR-080), for a blob above 1 MiB that was committed.
//!
//! A write goes to a temporary file, is checked against the declared size and
//! identifier, is synced, then renamed. Anything else leaves nothing behind.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use thiserror::Error;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::challenge;
use crate::merkle::{self, Hash, LEAF_BYTES};

/// A tenant's storage client key: the Ed25519 public key of its TLS client
/// certificate.
pub type TenantKey = [u8; 32];

/// The allocation unit a blob's disk use is rounded up to.
const DISK_BLOCK: u64 = 4096;

/// Names one storage key has on this node, over all leases, whatever its quota
/// (ADR-068 Amendment 2): a bound on the memory their journals take.
pub const MAX_NAMES: u64 = 1_000_000;
/// A storage key gets one name for each of these bytes of its quota.
const QUOTA_PER_NAME: u64 = 1024;

/// The disk a journal of `length` bytes takes.
fn journal_bytes(length: u64) -> u64 {
    length.div_ceil(DISK_BLOCK) * DISK_BLOCK
}

/// The disk a blob of `size` bytes takes, which is what quotas count: its
/// content, its leaf cache and its challenge leaf cache, each in whole blocks.
pub(crate) fn disk_bytes(size: u64) -> u64 {
    let blocks = |bytes: u64| bytes.div_ceil(DISK_BLOCK) * DISK_BLOCK;
    let challenge = blocks(challenge_cache_bytes(size));
    blocks(size) + blocks(merkle::leaf_count(size) * 32) + challenge
}

/// The number of challenge leaves of a blob of `size` bytes.
fn challenge_count(size: u64) -> u64 {
    size.div_ceil(challenge::LEAF_BYTES as u64)
}

/// The size of a blob's challenge cache: its whole challenge tree.
fn challenge_cache_bytes(size: u64) -> u64 {
    let leaves = usize::try_from(challenge_count(size)).unwrap_or(usize::MAX);
    32 * merkle::level_sizes(leaves)
        .map(|len| len as u64)
        .sum::<u64>()
}

/// The path of leaf `index` read from a cached tree of `leaves` leaves, or
/// `None` if the cache does not have the size of one. The caller checks the
/// path against the root.
fn cached_path(cache: &Path, leaves: usize, index: usize, bytes: u64) -> Option<Vec<Hash>> {
    use std::io::{Read, Seek};

    let mut file = std::fs::File::open(cache).ok()?;
    if file.metadata().ok()?.len() != bytes {
        return None;
    }
    let (mut at, mut offset) = (index, 0u64);
    let mut path = Vec::new();
    for len in merkle::level_sizes(leaves) {
        if at ^ 1 < len {
            let mut sibling = [0; 32];
            file.seek(io::SeekFrom::Start(offset + 32 * (at ^ 1) as u64))
                .ok()?;
            file.read_exact(&mut sibling).ok()?;
            path.push(sibling);
        }
        offset += 32 * len as u64;
        at >>= 1;
    }
    Some(path)
}

/// What the operator allows.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Bytes of disk the node's blobs may take in total.
    pub quota_bytes: u64,
    /// A smaller blob is refused, which bounds how many files a quota allows.
    pub min_blob_bytes: u64,
    pub max_blob_bytes: u64,
    /// The listed tenants and the bytes each may hold.
    pub tenants: HashMap<TenantKey, u64>,
    /// The tenants that may grant a read (ADR-068 Amendment 1), each with the
    /// BLAKE2b-256 of its composite public key.
    pub grant_keys: HashMap<TenantKey, [u8; 32]>,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("this tenant key is not listed on this node")]
    UnknownTenant,
    #[error("the blob is under a storage commitment, which has to end first")]
    Committed,
    #[error("an empty blob is not allowed")]
    EmptyBlob,
    #[error("the blob is {size} bytes, below the minimum of {min}")]
    TooSmall { size: u64, min: u64 },
    #[error("the blob is {size} bytes, above the limit of {max}")]
    TooLarge { size: u64, max: u64 },
    #[error("the tenant's storage quota on this node is exhausted")]
    TenantQuota,
    #[error("the storage quota of this node is exhausted")]
    NodeQuota,
    #[error("the data does not have the declared size")]
    SizeMismatch,
    #[error("the content does not match blob_id")]
    DigestMismatch,
    #[error("this storage key holds as many names as it may")]
    TooManyNames,
    #[error("the node does not hold this blob")]
    NotFound,
    #[error("the blob has no leaf with this index")]
    NoSuchLeaf,
    #[error("the stored blob no longer matches its identifier")]
    Corrupt,
    #[error("storage input/output failed")]
    Io(#[from] io::Error),
}

#[derive(Debug, Default)]
struct Usage {
    /// Disk taken by committed blobs.
    held: HashMap<TenantKey, u64>,
    /// Disk promised to uploads in progress.
    reserved: HashMap<TenantKey, u64>,
    /// Tenants with a replacement of a held blob under way above their quota.
    replacing: HashSet<TenantKey>,
    /// Disk taken by the journals of a tenant's names.
    journals: HashMap<TenantKey, u64>,
    /// Names a tenant holds or is writing.
    names: HashMap<TenantKey, u64>,
}

impl Usage {
    fn of(&self, tenant: &TenantKey) -> u64 {
        self.held.get(tenant).copied().unwrap_or(0)
            + self.reserved.get(tenant).copied().unwrap_or(0)
            + self.journals.get(tenant).copied().unwrap_or(0)
    }

    fn total(&self) -> u64 {
        self.held.values().sum::<u64>()
            + self.reserved.values().sum::<u64>()
            + self.journals.values().sum::<u64>()
    }
}

#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    blobs: PathBuf,
    limits: Limits,
    usage: Mutex<Usage>,
    temporary: AtomicU64,
    /// The blobs under an accepted commitment, which are not deleted.
    committed: Mutex<HashMap<TenantKey, HashSet<Hash>>>,
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

async fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).await
}

fn write_cache(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    io::Write::write_all(&mut options.open(path)?, content)
}

fn parse_name(name: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(name, &mut out).ok()?;
    // Only the form this store writes.
    (hex::encode(out) == name).then_some(out)
}

/// Calls `visit` with each committed blob below `root`, and `other` with every
/// other file of a tenant directory.
fn walk(
    root: &Path,
    mut visit: impl FnMut(TenantKey, u64),
    mut other: impl FnMut(&Path, &str),
) -> io::Result<()> {
    let tenants = match fs::read_dir(root.join("blobs")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for tenant in tenants {
        let tenant = tenant?;
        let Some(key) = tenant.file_name().to_str().and_then(parse_name) else {
            continue;
        };
        for entry in fs::read_dir(tenant.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if parse_name(name).is_some() {
                match entry.metadata() {
                    Ok(metadata) => visit(key, metadata.len()),
                    // Deleted since the directory was read.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            } else {
                other(&entry.path(), name);
            }
        }
    }
    Ok(())
}

/// The disk the blobs and the journals below `root` take, for the capacity the
/// Agent advertises when no store is open in this process.
pub fn held_bytes(root: &Path) -> io::Result<u64> {
    let mut total = 0;
    walk(root, |_, size| total += disk_bytes(size), |_, _| {})?;
    crate::books::scan(root, false, |_, _, length| total += journal_bytes(length))?;
    Ok(total)
}

impl Store {
    /// The disk all held blobs and journals take.
    pub fn held_total(&self) -> u64 {
        let usage = self.usage();
        usage.held.values().sum::<u64>() + usage.journals.values().sum::<u64>()
    }

    /// Counts one more name of `tenant`, if it may have one.
    pub(crate) fn take_name(&self, tenant: &TenantKey) -> Result<(), StoreError> {
        let quota = *self
            .limits
            .tenants
            .get(tenant)
            .ok_or(StoreError::UnknownTenant)?;
        let allowed = (quota / QUOTA_PER_NAME).min(MAX_NAMES);
        let mut usage = self.usage();
        let names = usage.names.entry(*tenant).or_default();
        if *names >= allowed {
            return Err(StoreError::TooManyNames);
        }
        *names += 1;
        Ok(())
    }

    /// Gives back a name that was not written down.
    pub(crate) fn drop_name(&self, tenant: &TenantKey) {
        let mut usage = self.usage();
        let names = usage.names.entry(*tenant).or_default();
        *names = names.saturating_sub(1);
    }

    /// Charges a journal of `tenant` that is about to grow from `from` to `to`
    /// bytes to its quota.
    pub(crate) fn grow_journal(
        &self,
        tenant: &TenantKey,
        from: u64,
        to: u64,
    ) -> Result<(), StoreError> {
        let more = journal_bytes(to).saturating_sub(journal_bytes(from));
        if more == 0 {
            return Ok(());
        }
        let mut usage = self.usage();
        self.check_quota(&usage, tenant, more)?;
        *usage.journals.entry(*tenant).or_default() += more;
        Ok(())
    }

    /// Undoes [`Store::grow_journal`] for a line that was not written.
    pub(crate) fn shrink_journal(&self, tenant: &TenantKey, from: u64, to: u64) {
        let less = journal_bytes(to).saturating_sub(journal_bytes(from));
        let mut usage = self.usage();
        let journals = usage.journals.entry(*tenant).or_default();
        *journals = journals.saturating_sub(less);
    }

    pub(crate) fn tenant_count(&self) -> usize {
        self.limits.tenants.len()
    }

    /// Opens the store at `root`, removing what interrupted writes left behind
    /// and counting what is held.
    pub fn open(root: &Path, limits: Limits) -> Result<Arc<Self>, StoreError> {
        let blobs = root.join("blobs");
        create_private_dir(&blobs)?;
        let mut usage = Usage::default();
        let mut leftovers = Vec::new();
        walk(
            root,
            |tenant, size| *usage.held.entry(tenant).or_default() += disk_bytes(size),
            |path, name| {
                // A cache whose blob is gone is a leftover too.
                let orphan = (name.ends_with(".leaves") || name.ends_with(".challenge"))
                    && !path.with_extension("").exists();
                if name.ends_with(".tmp") || orphan {
                    leftovers.push(path.to_path_buf());
                }
            },
        )?;
        for path in leftovers {
            fs::remove_file(path)?;
        }
        crate::books::scan(root, true, |tenant, names, length| {
            *usage.names.entry(tenant).or_default() += names;
            *usage.journals.entry(tenant).or_default() += journal_bytes(length);
        })?;
        Ok(Arc::new(Self {
            root: root.to_path_buf(),
            blobs,
            limits,
            usage: Mutex::new(usage),
            temporary: AtomicU64::new(0),
            committed: Mutex::default(),
        }))
    }

    /// The directory the store was opened at.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub fn allows(&self, tenant: &TenantKey) -> bool {
        self.limits.tenants.contains_key(tenant)
    }

    pub(crate) fn tenants(&self) -> impl Iterator<Item = &TenantKey> {
        self.limits.tenants.keys()
    }

    /// Whom a read grant is accepted from.
    pub fn grant_keys(&self) -> &HashMap<TenantKey, [u8; 32]> {
        &self.limits.grant_keys
    }

    fn usage(&self) -> MutexGuard<'_, Usage> {
        // The counters are updated in single statements, so a panic elsewhere
        // cannot leave them half written.
        self.usage
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn directory(&self, tenant: &TenantKey) -> PathBuf {
        self.blobs.join(hex::encode(tenant))
    }

    fn blob_path(&self, tenant: &TenantKey, id: &Hash) -> PathBuf {
        self.directory(tenant).join(hex::encode(id))
    }

    fn leaves_path(&self, tenant: &TenantKey, id: &Hash) -> PathBuf {
        self.directory(tenant)
            .join(format!("{}.leaves", hex::encode(id)))
    }

    fn challenge_path(&self, tenant: &TenantKey, id: &Hash) -> PathBuf {
        self.directory(tenant)
            .join(format!("{}.challenge", hex::encode(id)))
    }

    fn temporary_path(&self, tenant: &TenantKey) -> PathBuf {
        let n = self.temporary.fetch_add(1, Ordering::Relaxed);
        self.directory(tenant)
            .join(format!("{}-{n}.tmp", std::process::id()))
    }

    fn check_quota(&self, usage: &Usage, tenant: &TenantKey, more: u64) -> Result<(), StoreError> {
        let allowed = *self
            .limits
            .tenants
            .get(tenant)
            .ok_or(StoreError::UnknownTenant)?;
        if usage.of(tenant).saturating_add(more) > allowed {
            return Err(StoreError::TenantQuota);
        }
        if usage.total().saturating_add(more) > self.limits.quota_bytes {
            return Err(StoreError::NodeQuota);
        }
        Ok(())
    }

    /// Starts an upload of `size` bytes named `id`, and reserves the space.
    ///
    /// A blob already held may be sent again, to retry or to repair it, even
    /// when the quota is full: one such replacement per tenant at a time.
    pub async fn begin_put(
        self: &Arc<Self>,
        tenant: TenantKey,
        id: Hash,
        size: u64,
    ) -> Result<Upload, StoreError> {
        self.begin(tenant, id, size, self.limits.min_blob_bytes)
            .await
    }

    /// As [`Store::begin_put`], without the minimum size: an observation batch
    /// or head written under a grant (ADR-068 Amendment 2) is small, and the
    /// grant's limits bound how many there are.
    pub(crate) async fn begin_granted_put(
        self: &Arc<Self>,
        tenant: TenantKey,
        id: Hash,
        size: u64,
    ) -> Result<Upload, StoreError> {
        self.begin(tenant, id, size, 1).await
    }

    async fn begin(
        self: &Arc<Self>,
        tenant: TenantKey,
        id: Hash,
        size: u64,
        min: u64,
    ) -> Result<Upload, StoreError> {
        if !self.allows(&tenant) {
            return Err(StoreError::UnknownTenant);
        }
        if size == 0 {
            return Err(StoreError::EmptyBlob);
        }
        if size > self.limits.max_blob_bytes {
            return Err(StoreError::TooLarge {
                size,
                max: self.limits.max_blob_bytes,
            });
        }
        if size < min {
            return Err(StoreError::TooSmall { size, min });
        }
        let (reserved, replacing) = {
            let mut usage = self.usage();
            let held = match fs::metadata(self.blob_path(&tenant, &id)) {
                Ok(metadata) => Some(metadata.len()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            let cost = disk_bytes(size);
            match self.check_quota(&usage, &tenant, cost) {
                Ok(()) => {
                    *usage.reserved.entry(tenant).or_default() += cost;
                    (cost, false)
                }
                // A replacement frees as much as it adds once committed.
                Err(_) if held == Some(size) && usage.replacing.insert(tenant) => (0, true),
                Err(error) => return Err(error),
            }
        };
        let mut upload = Upload {
            store: Arc::clone(self),
            tenant,
            id,
            size,
            reserved,
            replacing,
            written: 0,
            leaf: Vec::new(),
            leaves: Vec::new(),
            path: self.temporary_path(&tenant),
            file: None,
        };
        create_private_dir(&self.directory(&tenant))?;
        upload.file = Some(create_private_file(&upload.path).await?);
        Ok(upload)
    }

    async fn open_file(&self, tenant: &TenantKey, id: &Hash) -> Result<File, StoreError> {
        if !self.allows(tenant) {
            return Err(StoreError::UnknownTenant);
        }
        match File::open(self.blob_path(tenant, id)).await {
            Ok(file) => Ok(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(StoreError::NotFound),
            Err(error) => Err(error.into()),
        }
    }

    /// The leaf hashes of an open blob: from the cache if the cache still
    /// names `id`, otherwise from the blob itself.
    async fn leaves(
        &self,
        tenant: &TenantKey,
        id: &Hash,
        file: &mut File,
        size: u64,
    ) -> Result<Vec<Hash>, StoreError> {
        if let Ok(cached) = tokio::fs::read(self.leaves_path(tenant, id)).await {
            if cached.len() as u64 == merkle::leaf_count(size) * 32 {
                let leaves: Vec<Hash> = cached.as_chunks::<32>().0.to_vec();
                if merkle::root(&leaves).as_ref() == Some(id) {
                    return Ok(leaves);
                }
            }
        }
        let mut leaves = Vec::new();
        for index in 0..merkle::leaf_count(size) {
            leaves.push(merkle::leaf_hash(&read_leaf(file, size, index).await?));
        }
        if merkle::root(&leaves).as_ref() != Some(id) {
            return Err(StoreError::Corrupt);
        }
        Ok(leaves)
    }

    /// Opens a blob for reading.
    pub async fn open_blob(&self, tenant: &TenantKey, id: &Hash) -> Result<Blob, StoreError> {
        let mut file = self.open_file(tenant, id).await?;
        let size = file.metadata().await?.len();
        let leaves = self.leaves(tenant, id, &mut file, size).await?;
        Ok(Blob { file, size, leaves })
    }

    /// One leaf and its inclusion path (ADR-068 §7).
    /// The stored size of a blob, without reading it.
    pub async fn size(&self, tenant: &TenantKey, id: &Hash) -> Result<u64, StoreError> {
        let file = self.open_file(tenant, id).await?;
        Ok(file.metadata().await?.len())
    }

    pub async fn challenge(
        &self,
        tenant: &TenantKey,
        id: &Hash,
        index: u64,
    ) -> Result<(Vec<u8>, Vec<Hash>), StoreError> {
        let mut blob = self.open_blob(tenant, id).await?;
        let path = usize::try_from(index)
            .ok()
            .and_then(|index| merkle::path(&blob.leaves, index))
            .ok_or(StoreError::NoSuchLeaf)?;
        let leaf = blob.read_leaf(index).await?;
        Ok((leaf, path))
    }

    /// One challenge leaf of a blob and its path to `root`, the blob's
    /// challenge root. It reads the path from the cached tree and hashes only
    /// that, so that a challenge costs the same however large the blobs are; a
    /// cache that no longer gives `root` is rebuilt from the blob.
    pub async fn challenge_sample(
        &self,
        tenant: &TenantKey,
        id: &Hash,
        root: &Hash,
        index: u64,
    ) -> Result<(Vec<u8>, Vec<Hash>), StoreError> {
        let size = self.size(tenant, id).await?;
        let count = challenge_count(size);
        if index >= count {
            return Err(StoreError::NoSuchLeaf);
        }
        let leaf = self.read_challenge_leaf(tenant, id, index).await?;
        let cache = self.challenge_path(tenant, id);
        let (leaves, at) = (
            usize::try_from(count).map_err(|_| StoreError::NoSuchLeaf)?,
            usize::try_from(index).map_err(|_| StoreError::NoSuchLeaf)?,
        );
        let bytes = challenge_cache_bytes(size);
        let cached = tokio::task::spawn_blocking(move || cached_path(&cache, leaves, at, bytes))
            .await
            .map_err(io::Error::other)?;
        let gives_root = |leaf: &[u8], path: &[Hash]| {
            merkle::root_from_path(leaf, index, count, path).as_ref() == Some(root)
        };
        if let Some(path) = cached {
            if gives_root(&leaf, &path) {
                return Ok((leaf, path));
            }
        }
        // Read whole, checked against the identifier, and cached again.
        let tree = merkle::Tree::new(self.challenge_leaves(tenant, id, None).await?)
            .ok_or(StoreError::Corrupt)?;
        let leaf = self.read_challenge_leaf(tenant, id, index).await?;
        let path = tree.path(at).ok_or(StoreError::NoSuchLeaf)?;
        if !gives_root(&leaf, &path) {
            return Err(StoreError::Corrupt);
        }
        Ok((leaf, path))
    }

    /// The hashes of the 4 KiB challenge leaves of a blob (ADR-080). With the
    /// root of an accepted commitment, a cache that still gives it is used;
    /// otherwise the blob is read whole and checked against its identifier.
    pub async fn challenge_leaves(
        &self,
        tenant: &TenantKey,
        id: &Hash,
        root: Option<&Hash>,
    ) -> Result<Vec<Hash>, StoreError> {
        let mut file = self.open_file(tenant, id).await?;
        let size = file.metadata().await?.len();
        if let Some(root) = root {
            if let Ok(cached) = tokio::fs::read(self.challenge_path(tenant, id)).await {
                if cached.len() as u64 == challenge_cache_bytes(size) {
                    let count = 32 * challenge_count(size) as usize;
                    let leaves: Vec<Hash> = cached[..count].as_chunks::<32>().0.to_vec();
                    if merkle::root(&leaves).as_ref() == Some(root) {
                        return Ok(leaves);
                    }
                }
            }
        }
        let (mut blob, mut leaves) = (Vec::new(), Vec::new());
        for index in 0..merkle::leaf_count(size) {
            let chunk = read_leaf(&mut file, size, index).await?;
            blob.push(merkle::leaf_hash(&chunk));
            leaves.extend(chunk.chunks(challenge::LEAF_BYTES).map(merkle::leaf_hash));
        }
        if merkle::root(&blob).as_ref() != Some(id)
            || root.is_some_and(|root| merkle::root(&leaves).as_ref() != Some(root))
        {
            return Err(StoreError::Corrupt);
        }
        let cache = merkle::Tree::new(leaves.clone())
            .ok_or(StoreError::Corrupt)?
            .concat();
        // Under the lock, so that a delete cannot leave the cache behind.
        let _usage = self.usage();
        if self.blob_path(tenant, id).exists() {
            if let Err(error) = write_cache(&self.challenge_path(tenant, id), &cache) {
                tracing::warn!(%error, "could not write a challenge leaf cache");
            }
        }
        Ok(leaves)
    }

    /// The bytes of one challenge leaf of a blob.
    pub async fn read_challenge_leaf(
        &self,
        tenant: &TenantKey,
        id: &Hash,
        index: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let mut file = self.open_file(tenant, id).await?;
        let size = file.metadata().await?.len();
        let leaf = challenge::LEAF_BYTES as u64;
        let start = index
            .checked_mul(leaf)
            .filter(|start| *start < size)
            .ok_or(StoreError::NoSuchLeaf)?;
        let mut out = vec![0; (size - start).min(leaf) as usize];
        file.seek(SeekFrom::Start(start)).await?;
        file.read_exact(&mut out).await?;
        Ok(out)
    }

    /// Replaces the blobs of `tenant` that must stay, with what `list` gives
    /// while no delete runs.
    pub(crate) fn hold_committed<E>(
        &self,
        tenant: &TenantKey,
        list: impl FnOnce() -> Result<HashSet<Hash>, E>,
    ) -> Result<(), E> {
        let mut committed = self
            .committed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        committed.insert(*tenant, list()?);
        Ok(())
    }

    /// Removes a blob. `false` if it was not held.
    pub fn delete(&self, tenant: &TenantKey, id: &Hash) -> Result<bool, StoreError> {
        if !self.allows(tenant) {
            return Err(StoreError::UnknownTenant);
        }
        let path = self.blob_path(tenant, id);
        let committed = self
            .committed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if committed.get(tenant).is_some_and(|held| held.contains(id)) {
            return Err(StoreError::Committed);
        }
        let mut usage = self.usage();
        let size = match fs::metadata(&path) {
            Ok(metadata) => disk_bytes(metadata.len()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        fs::remove_file(&path)?;
        let held = usage.held.entry(*tenant).or_default();
        *held = held.saturating_sub(size);
        match fs::remove_file(self.challenge_path(tenant, id)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        match fs::remove_file(self.leaves_path(tenant, id)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(true),
        }
    }
}

async fn read_leaf(file: &mut File, size: u64, index: u64) -> Result<Vec<u8>, StoreError> {
    let start = index * LEAF_BYTES as u64;
    let length = size.saturating_sub(start).min(LEAF_BYTES as u64);
    let mut leaf = vec![0; length as usize];
    file.seek(SeekFrom::Start(start)).await?;
    file.read_exact(&mut leaf).await?;
    Ok(leaf)
}

/// A blob open for reading. It stays readable if it is deleted meanwhile.
#[derive(Debug)]
pub struct Blob {
    file: File,
    pub size: u64,
    pub leaves: Vec<Hash>,
}

impl Blob {
    pub async fn read_leaf(&mut self, index: u64) -> Result<Vec<u8>, StoreError> {
        read_leaf(&mut self.file, self.size, index).await
    }
}

/// An upload in progress. Dropping it without [`Upload::commit`] removes the
/// temporary file and releases the reserved space.
#[derive(Debug)]
pub struct Upload {
    store: Arc<Store>,
    tenant: TenantKey,
    id: Hash,
    size: u64,
    reserved: u64,
    /// This upload holds its tenant's replacement slot.
    replacing: bool,
    written: u64,
    /// The bytes of the leaf being filled.
    leaf: Vec<u8>,
    leaves: Vec<Hash>,
    path: PathBuf,
    file: Option<File>,
}

impl Upload {
    pub async fn write(&mut self, mut data: &[u8]) -> Result<(), StoreError> {
        self.written = self.written.saturating_add(data.len() as u64);
        if self.written > self.size {
            return Err(StoreError::SizeMismatch);
        }
        let file = self.file.as_mut().ok_or(StoreError::SizeMismatch)?;
        file.write_all(data).await?;
        while !data.is_empty() {
            let take = (LEAF_BYTES - self.leaf.len()).min(data.len());
            self.leaf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.leaf.len() == LEAF_BYTES {
                self.leaves.push(merkle::leaf_hash(&self.leaf));
                self.leaf.clear();
            }
        }
        Ok(())
    }

    /// Checks the size and the identifier and syncs the bytes, which are still
    /// no blob: a caller that has to write something down first does it between
    /// this and [`Upload::commit`].
    pub(crate) async fn seal(&mut self) -> Result<(), StoreError> {
        if self.file.is_none() {
            return Ok(());
        }
        if self.written != self.size {
            return Err(StoreError::SizeMismatch);
        }
        if !self.leaf.is_empty() {
            self.leaves.push(merkle::leaf_hash(&self.leaf));
            self.leaf.clear();
        }
        if merkle::root(&self.leaves) != Some(self.id) {
            return Err(StoreError::DigestMismatch);
        }
        let mut file = self.file.take().ok_or(StoreError::SizeMismatch)?;
        file.flush().await?;
        file.sync_all().await?;
        Ok(())
    }

    /// Checks the size and the identifier, then makes the blob durable.
    pub async fn commit(mut self) -> Result<(), StoreError> {
        self.seal().await?;
        let store = Arc::clone(&self.store);
        let target = store.blob_path(&self.tenant, &self.id);
        let cost = disk_bytes(self.size);
        {
            let mut usage = store.usage();
            let already_held = target.exists();
            // Held when the upload began and deleted since: the space was
            // never reserved, so it has to be available now.
            if !already_held && self.reserved == 0 {
                store.check_quota(&usage, &self.tenant, cost)?;
            }
            // Renaming over a held copy also repairs a damaged one.
            fs::rename(&self.path, &target)?;
            if !already_held {
                *usage.held.entry(self.tenant).or_default() += cost;
            }
            let reserved = usage.reserved.entry(self.tenant).or_default();
            *reserved = reserved.saturating_sub(self.reserved);
            self.reserved = 0;
            // Under the lock, so that a delete cannot leave the cache behind.
            // It is only a cache: without it, the blob is hashed again.
            if let Err(error) = write_cache(
                &store.leaves_path(&self.tenant, &self.id),
                &self.leaves.concat(),
            ) {
                tracing::warn!(%error, "could not write a leaf cache");
            }
        }
        // The rename is durable once its directory is synced.
        File::open(store.directory(&self.tenant))
            .await?
            .sync_all()
            .await?;
        Ok(())
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        // After a commit the file has been renamed and nothing is reserved.
        if let Err(error) = fs::remove_file(&self.path) {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(%error, "could not remove an abandoned upload");
            }
        }
        if self.reserved > 0 || self.replacing {
            let mut usage = self.store.usage();
            let reserved = usage.reserved.entry(self.tenant).or_default();
            *reserved = reserved.saturating_sub(self.reserved);
            if self.replacing {
                usage.replacing.remove(&self.tenant);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: TenantKey = [1; 32];
    const BOB: TenantKey = [2; 32];
    /// The disk a blob of at most one block takes: it, and its two caches.
    const C: u64 = 3 * DISK_BLOCK;

    fn limits(node: u64, alice: u64, bob: u64) -> Limits {
        Limits {
            quota_bytes: node,
            min_blob_bytes: 1,
            max_blob_bytes: 4 * LEAF_BYTES as u64,
            tenants: HashMap::from([(ALICE, alice), (BOB, bob)]),
            grant_keys: HashMap::new(),
        }
    }

    fn blob(size: usize, seed: u8) -> (Vec<u8>, Hash) {
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8 ^ seed).collect();
        let leaves: Vec<Hash> = data.chunks(LEAF_BYTES).map(merkle::leaf_hash).collect();
        let id = merkle::root(&leaves).unwrap();
        (data, id)
    }

    async fn put(
        store: &Arc<Store>,
        tenant: TenantKey,
        data: &[u8],
        id: Hash,
    ) -> Result<(), StoreError> {
        let mut upload = store.begin_put(tenant, id, data.len() as u64).await?;
        // Pieces that do not follow leaf boundaries.
        for piece in data.chunks(700_001) {
            upload.write(piece).await?;
        }
        upload.commit().await
    }

    /// A challenge cache as the store writes it.
    fn whole(leaves: &[Hash]) -> Vec<u8> {
        merkle::Tree::new(leaves.to_vec()).unwrap().concat()
    }

    fn files(root: &Path) -> Vec<String> {
        let mut names = Vec::new();
        let Ok(tenants) = fs::read_dir(root.join("blobs")) else {
            return names;
        };
        for tenant in tenants {
            for entry in fs::read_dir(tenant.unwrap().path()).unwrap() {
                names.push(entry.unwrap().file_name().into_string().unwrap());
            }
        }
        names.sort();
        names
    }

    #[tokio::test]
    async fn challenge_leaves_are_cached_checked_and_removed_with_the_blob() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(1 << 30, 1 << 30, 1 << 30)).unwrap();
        let (data, id) = blob(LEAF_BYTES + 5000, 3);
        put(&store, ALICE, &data, id).await.unwrap();
        let cache = format!("{}.challenge", hex::encode(id));

        let leaves = store.challenge_leaves(&ALICE, &id, None).await.unwrap();
        let tree = challenge::Blob::new(id, &data).unwrap();
        assert_eq!(merkle::root(&leaves), Some(tree.root()));
        assert!(files(dir.path()).contains(&cache));
        let second = store.read_challenge_leaf(&ALICE, &id, 1).await.unwrap();
        assert_eq!(second, data[4096..8192]);
        assert_eq!(
            store.read_challenge_leaf(&ALICE, &id, 257).await.unwrap(),
            data[257 * 4096..]
        );
        assert!(matches!(
            store.read_challenge_leaf(&ALICE, &id, 258).await,
            Err(StoreError::NoSuchLeaf)
        ));

        // A cache that no longer gives the root is rebuilt from the blob.
        let path = store.challenge_path(&ALICE, &id);
        let cached = fs::read(&path).unwrap();
        fs::write(&path, vec![0; cached.len()]).unwrap();
        let root = tree.root();
        assert_eq!(
            store
                .challenge_leaves(&ALICE, &id, Some(&root))
                .await
                .unwrap(),
            leaves
        );
        assert_eq!(fs::read(&path).unwrap(), whole(&leaves));

        // A sample reads its path from the cache; a level above the leaves that
        // was spoiled is found out and the cache rebuilt.
        for index in [0, 1, 255, 257] {
            let (leaf, proof) = store
                .challenge_sample(&ALICE, &id, &root, index)
                .await
                .unwrap();
            assert_eq!(Some(proof), merkle::path(&leaves, index as usize));
            assert_eq!(leaf, data.chunks(4096).nth(index as usize).unwrap());
        }
        let mut spoiled = whole(&leaves);
        spoiled[32 * leaves.len()..].fill(0);
        fs::write(&path, &spoiled).unwrap();
        let (_, proof) = store.challenge_sample(&ALICE, &id, &root, 0).await.unwrap();
        assert_eq!(Some(proof), merkle::path(&leaves, 0));
        assert_eq!(fs::read(&path).unwrap(), whole(&leaves));
        assert!(matches!(
            store.challenge_sample(&ALICE, &id, &root, 258).await,
            Err(StoreError::NoSuchLeaf)
        ));

        // A blob whose bytes changed is not given a new root.
        let mut spoiled = data.clone();
        spoiled[0] ^= 1;
        fs::write(store.blob_path(&ALICE, &id), &spoiled).unwrap();
        assert!(matches!(
            store.challenge_sample(&ALICE, &id, &root, 0).await,
            Err(StoreError::Corrupt)
        ));
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            store.challenge_leaves(&ALICE, &id, Some(&root)).await,
            Err(StoreError::Corrupt)
        ));

        fs::write(store.blob_path(&ALICE, &id), &data).unwrap();
        store.challenge_leaves(&ALICE, &id, None).await.unwrap();
        assert!(store.delete(&ALICE, &id).unwrap());
        assert!(files(dir.path()).is_empty());
        assert_eq!(store.held_total(), 0);

        // A blob of one leaf of the blob tree is cached too: a round samples
        // many of them, once for each validator.
        let (small, id) = blob(9000, 4);
        put(&store, ALICE, &small, id).await.unwrap();
        let leaves = store.challenge_leaves(&ALICE, &id, None).await.unwrap();
        let cache = store.challenge_path(&ALICE, &id);
        assert_eq!(fs::read(&cache).unwrap(), whole(&leaves));
        assert_eq!(held_bytes(dir.path()).unwrap(), disk_bytes(9000));
    }

    #[tokio::test]
    async fn put_read_audit_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(1 << 30, 1 << 30, 1 << 30)).unwrap();
        let (data, id) = blob(2 * LEAF_BYTES + 5, 0);
        put(&store, ALICE, &data, id).await.unwrap();
        assert_eq!(
            held_bytes(dir.path()).unwrap(),
            disk_bytes(data.len() as u64)
        );
        assert_eq!(store.held_total(), disk_bytes(data.len() as u64));

        let mut read = store.open_blob(&ALICE, &id).await.unwrap();
        let mut back = Vec::new();
        for index in 0..read.leaves.len() as u64 {
            back.extend(read.read_leaf(index).await.unwrap());
        }
        assert_eq!(back, data);

        let (leaf, path) = store.challenge(&ALICE, &id, 2).await.unwrap();
        assert!(merkle::verify(&id, &leaf, 2, 3, &path));
        assert!(matches!(
            store.challenge(&ALICE, &id, 3).await,
            Err(StoreError::NoSuchLeaf)
        ));

        assert!(store.delete(&ALICE, &id).unwrap());
        assert!(!store.delete(&ALICE, &id).unwrap());
        assert!(files(dir.path()).is_empty());
        assert!(matches!(
            store.open_blob(&ALICE, &id).await,
            Err(StoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn one_tenant_cannot_read_or_delete_anothers_blob() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(1 << 30, 1 << 30, 1 << 30)).unwrap();
        let (data, id) = blob(100, 0);
        put(&store, ALICE, &data, id).await.unwrap();
        assert!(matches!(
            store.open_blob(&BOB, &id).await,
            Err(StoreError::NotFound)
        ));
        assert!(!store.delete(&BOB, &id).unwrap());
        assert!(store.open_blob(&ALICE, &id).await.is_ok());
        assert!(matches!(
            put(&store, [9; 32], &data, id).await,
            Err(StoreError::UnknownTenant)
        ));
    }

    #[tokio::test]
    async fn a_refused_or_interrupted_upload_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(C, C, C)).unwrap();
        let (data, id) = blob(600, 0);
        let (_, other) = blob(600, 1);

        assert!(matches!(
            put(&store, ALICE, &data, other).await,
            Err(StoreError::DigestMismatch)
        ));
        let mut short = store.begin_put(ALICE, id, 600).await.unwrap();
        short.write(&data[..10]).await.unwrap();
        assert!(matches!(
            short.commit().await,
            Err(StoreError::SizeMismatch)
        ));
        let mut long = store.begin_put(ALICE, id, 10).await.unwrap();
        assert!(matches!(
            long.write(&data).await,
            Err(StoreError::SizeMismatch)
        ));
        drop(long);
        let mut dropped = store.begin_put(ALICE, id, 600).await.unwrap();
        dropped.write(&data[..300]).await.unwrap();
        drop(dropped);

        assert!(files(dir.path()).is_empty());
        // Every reservation was released.
        put(&store, ALICE, &data, id).await.unwrap();
    }

    #[tokio::test]
    async fn quotas_and_size_limits() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(2 * C, C, 2 * C)).unwrap();
        let (data, id) = blob(600, 0);
        put(&store, ALICE, &data, id).await.unwrap();
        // A retry of a held blob succeeds although no quota is left for it.
        put(&store, ALICE, &data, id).await.unwrap();

        let (more, more_id) = blob(200, 1);
        assert!(matches!(
            put(&store, ALICE, &more, more_id).await,
            Err(StoreError::TenantQuota)
        ));
        let (big, big_id) = blob(5000, 2);
        assert!(matches!(
            put(&store, BOB, &big, big_id).await,
            Err(StoreError::NodeQuota)
        ));
        assert!(matches!(
            store.begin_put(ALICE, id, 0).await,
            Err(StoreError::EmptyBlob)
        ));
        assert!(matches!(
            store.begin_put(ALICE, id, 4 * LEAF_BYTES as u64 + 1).await,
            Err(StoreError::TooLarge { .. })
        ));

        // A reservation counts while the upload is open.
        let open = store.begin_put(BOB, more_id, 200).await.unwrap();
        let (third, third_id) = blob(300, 3);
        assert!(matches!(
            put(&store, BOB, &third, third_id).await,
            Err(StoreError::NodeQuota)
        ));
        drop(open);
        put(&store, BOB, &third, third_id).await.unwrap();
    }

    #[tokio::test]
    async fn a_restart_counts_what_is_held_and_removes_temporary_files() {
        let dir = tempfile::tempdir().unwrap();
        let (data, id) = blob(600, 0);
        {
            let store = Store::open(dir.path(), limits(C, C, C)).unwrap();
            put(&store, ALICE, &data, id).await.unwrap();
        }
        fs::write(
            dir.path()
                .join("blobs")
                .join(hex::encode(ALICE))
                .join("1-1.tmp"),
            b"partial",
        )
        .unwrap();
        let store = Store::open(dir.path(), limits(C, C, C)).unwrap();
        assert!(!files(dir.path()).iter().any(|name| name.ends_with(".tmp")));
        let (more, more_id) = blob(500, 1);
        assert!(matches!(
            put(&store, ALICE, &more, more_id).await,
            Err(StoreError::TenantQuota)
        ));
    }

    #[tokio::test]
    async fn damage_is_detected_and_a_new_put_repairs_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(1 << 30, 1 << 30, 1 << 30)).unwrap();
        let (data, id) = blob(LEAF_BYTES + 9, 0);
        put(&store, ALICE, &data, id).await.unwrap();

        // A flipped byte: the audit answer no longer proves the leaf.
        let path = store.blob_path(&ALICE, &id);
        let mut damaged = data.clone();
        damaged[3] ^= 1;
        fs::write(&path, &damaged).unwrap();
        let (leaf, proof) = store.challenge(&ALICE, &id, 0).await.unwrap();
        assert!(!merkle::verify(&id, &leaf, 0, 2, &proof));
        // Without the cache the node sees it too.
        fs::remove_file(store.leaves_path(&ALICE, &id)).unwrap();
        assert!(matches!(
            store.open_blob(&ALICE, &id).await,
            Err(StoreError::Corrupt)
        ));

        put(&store, ALICE, &data, id).await.unwrap();
        assert!(store.open_blob(&ALICE, &id).await.is_ok());
        assert_eq!(store.held_total(), disk_bytes(data.len() as u64));
    }

    #[tokio::test]
    async fn a_quota_bounds_the_disk_and_the_number_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut limits = limits(1 << 20, 1 << 20, 1 << 20);
        limits.min_blob_bytes = crate::MIN_BLOB_BYTES;
        let store = Store::open(dir.path(), limits).unwrap();
        let (small, small_id) = blob(crate::MIN_BLOB_BYTES as usize - 1, 0);
        assert!(matches!(
            put(&store, ALICE, &small, small_id).await,
            Err(StoreError::TooSmall { .. })
        ));
        let mut accepted = 0;
        for seed in 0..32 {
            let (data, id) = blob(crate::MIN_BLOB_BYTES as usize, seed);
            if put(&store, ALICE, &data, id).await.is_ok() {
                accepted += 1;
            }
        }
        assert_eq!(accepted, (1 << 20) / disk_bytes(crate::MIN_BLOB_BYTES));
    }

    #[tokio::test]
    async fn sending_a_held_blob_again_takes_no_unbounded_space() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(C, C, C)).unwrap();
        let (data, id) = blob(600, 0);
        put(&store, ALICE, &data, id).await.unwrap();
        // Another size under the same name is not a retry.
        assert!(matches!(
            store.begin_put(ALICE, id, 4 * LEAF_BYTES as u64).await,
            Err(StoreError::TenantQuota)
        ));
        let first = store.begin_put(ALICE, id, 600).await.unwrap();
        assert!(matches!(
            store.begin_put(ALICE, id, 600).await,
            Err(StoreError::TenantQuota)
        ));
        drop(first);
        put(&store, ALICE, &data, id).await.unwrap();
        put(&store, ALICE, &data, id).await.unwrap();
    }

    #[tokio::test]
    async fn a_restart_removes_a_leaf_cache_without_its_blob() {
        let dir = tempfile::tempdir().unwrap();
        let (data, id) = blob(600, 0);
        let store = Store::open(dir.path(), limits(C, C, C)).unwrap();
        put(&store, ALICE, &data, id).await.unwrap();
        fs::remove_file(store.blob_path(&ALICE, &id)).unwrap();
        drop(store);
        Store::open(dir.path(), limits(C, C, C)).unwrap();
        assert!(files(dir.path()).is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn counting_succeeds_while_blobs_come_and_go() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), limits(1 << 30, 1 << 30, 1 << 30)).unwrap();
        let blobs: Vec<_> = (0..100).map(|seed| blob(64, seed)).collect();
        for (data, id) in &blobs {
            put(&store, ALICE, data, *id).await.unwrap();
        }
        let root = dir.path().to_path_buf();
        let counting = tokio::task::spawn_blocking(move || {
            (0..200).try_for_each(|_| held_bytes(&root).map(drop))
        });
        while !counting.is_finished() {
            for (data, id) in &blobs {
                store.delete(&ALICE, id).unwrap();
                put(&store, ALICE, data, *id).await.unwrap();
            }
        }
        counting.await.unwrap().unwrap();
    }
}
