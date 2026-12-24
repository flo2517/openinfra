//! The blob lists behind a node's storage commitments (ADR-080 §2). The chain
//! holds a root and a number of leaves; the node keeps which blobs they stand
//! for, with each blob's challenge root, so that a challenge reads only what
//! it samples.
//!
//! A tenant records a list (pending). The Agent moves it to accepted when the
//! chain proposal names the same terms, and no blob of an accepted list can be
//! deleted until the chain needs that list no more.

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use crate::challenge::{Commitment, Entry, Sums};
use crate::merkle::{self, Hash};
use crate::store::{Store, StoreError, TenantKey};

/// The most blobs one commitment covers: as many as the largest message the
/// node takes can name.
pub const MAX_COMMITTED_BLOBS: usize = 30_000;
/// The most lists a tenant has waiting; the oldest goes first. An accepted list
/// is not one of them.
const MAX_PENDING: usize = 8;
/// A blob id, its challenge root and its number of leaves.
const ENTRY_BYTES: usize = 32 + 32 + 8;

const PENDING: &str = "pending";
const ACCEPTED: &str = "accepted";

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("a commitment names from 1 to {MAX_COMMITTED_BLOBS} blobs, none twice")]
    BlobList,
    #[error("no list is recorded for these terms")]
    Unknown,
    #[error("the recorded list does not give these terms")]
    Terms,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("a commitment record could not be read or written")]
    Io(#[from] io::Error),
}

#[derive(Debug)]
pub struct Records {
    dir: PathBuf,
    store: Arc<Store>,
}

impl Records {
    /// Opens the records under `dir` and holds back the blobs of every accepted
    /// list. What cannot be read is logged and left out: a damaged record must
    /// not stop the Agent, and the list is taken again from the tenant's.
    pub fn open(dir: &Path, store: Arc<Store>) -> Arc<Self> {
        let records = Self {
            dir: dir.to_path_buf(),
            store,
        };
        for tenant in records.store.tenants().copied().collect::<Vec<_>>() {
            if let Err(error) = records.hold(&tenant) {
                tracing::error!(
                    %error,
                    tenant = %hex::encode(tenant),
                    "the storage commitment records of a tenant cannot be read"
                );
            }
        }
        Arc::new(records)
    }

    fn folder(&self, kind: &str, tenant: &TenantKey) -> PathBuf {
        self.dir.join(kind).join(hex::encode(tenant))
    }

    /// Records a tenant's list as pending and returns the terms this node's disk
    /// gives for it. Every blob is read and checked against its identifier.
    pub async fn record(
        &self,
        tenant: &TenantKey,
        blobs: &[Hash],
    ) -> Result<Commitment, RecordError> {
        let distinct: HashSet<&Hash> = blobs.iter().collect();
        if blobs.is_empty() || blobs.len() > MAX_COMMITTED_BLOBS || distinct.len() != blobs.len() {
            return Err(RecordError::BlobList);
        }
        let mut entries = Vec::with_capacity(blobs.len());
        for id in blobs {
            let leaves = self.store.challenge_leaves(tenant, id, None).await?;
            entries.push(Entry {
                blob_id: *id,
                root: merkle::root(&leaves).ok_or(RecordError::BlobList)?,
                leaves: leaves.len() as u64,
            });
        }
        let encoded = encode(&entries);
        let commitment = Sums::new(entries)
            .ok_or(RecordError::BlobList)?
            .commitment();
        let folder = self.folder(PENDING, tenant);
        write(&folder, &commitment.root, &encoded)?;
        evict(&folder, MAX_PENDING)?;
        Ok(commitment)
    }

    /// The tree of the accepted list whose root is `root`.
    pub fn sums(&self, tenant: &TenantKey, root: &Hash) -> Result<Sums, RecordError> {
        read(&self.folder(ACCEPTED, tenant), root)?.ok_or(RecordError::Unknown)
    }

    /// Takes the list that gives exactly `root` and `leaves` as accepted: from
    /// here on its blobs cannot be deleted. Every blob has to be on disk still.
    pub async fn accept(
        &self,
        tenant: &TenantKey,
        root: &Hash,
        leaves: u64,
    ) -> Result<(), RecordError> {
        let accepted = self.folder(ACCEPTED, tenant);
        // A damaged accepted list is replaced by the tenant's.
        let sums = match read(&accepted, root) {
            Ok(Some(sums)) => sums,
            _ => read(&self.folder(PENDING, tenant), root)?.ok_or(RecordError::Unknown)?,
        };
        if sums.commitment()
            != (Commitment {
                root: *root,
                leaves,
            })
        {
            return Err(RecordError::Terms);
        }
        write(&accepted, root, &encode(sums.entries()))?;
        self.hold(tenant)?;
        for entry in sums.entries() {
            // A blob deleted since it was recorded is not committed to.
            self.store.size(tenant, &entry.blob_id).await?;
        }
        Ok(())
    }

    /// Drops every accepted list of `tenant` but those named, and frees their
    /// blobs.
    pub fn keep(&self, tenant: &TenantKey, roots: &[Hash]) -> Result<(), RecordError> {
        let folder = self.folder(ACCEPTED, tenant);
        for (path, root) in files(&folder)? {
            if !roots.contains(&root) {
                std::fs::remove_file(path)?;
            }
        }
        self.hold(tenant)
    }

    /// Gives the store the blobs of the tenant's accepted lists.
    fn hold(&self, tenant: &TenantKey) -> Result<(), RecordError> {
        let folder = self.folder(ACCEPTED, tenant);
        self.store.hold_committed(tenant, || {
            let mut held = HashSet::new();
            for (path, root) in files(&folder)? {
                match read(&folder, &root) {
                    Ok(Some(sums)) => held.extend(sums.entries().iter().map(|entry| entry.blob_id)),
                    Ok(None) => {}
                    Err(error) => tracing::warn!(
                        %error,
                        record = %path.display(),
                        "a storage commitment record is damaged"
                    ),
                }
            }
            Ok(held)
        })
    }
}

fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * ENTRY_BYTES);
    for entry in entries {
        out.extend_from_slice(&entry.blob_id);
        out.extend_from_slice(&entry.root);
        out.extend_from_slice(&entry.leaves.to_le_bytes());
    }
    out
}

/// The list named `root`, if it is there and still gives that root.
fn read(folder: &Path, root: &Hash) -> Result<Option<Sums>, RecordError> {
    let data = match std::fs::read(folder.join(hex::encode(root))) {
        Ok(data) => data,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let (entries, rest) = data.as_chunks::<ENTRY_BYTES>();
    if !rest.is_empty() || entries.len() > MAX_COMMITTED_BLOBS {
        return Err(RecordError::Terms);
    }
    let entries = entries
        .iter()
        .map(|raw| {
            let mut entry = Entry {
                blob_id: [0; 32],
                root: [0; 32],
                leaves: 0,
            };
            entry.blob_id.copy_from_slice(&raw[..32]);
            entry.root.copy_from_slice(&raw[32..64]);
            let mut leaves = [0; 8];
            leaves.copy_from_slice(&raw[64..]);
            entry.leaves = u64::from_le_bytes(leaves);
            entry
        })
        .collect();
    match Sums::new(entries) {
        Some(sums) if sums.commitment().root == *root => Ok(Some(sums)),
        _ => Err(RecordError::Terms),
    }
}

/// Writes a list whole or not at all, and to the disk before it counts.
fn write(folder: &Path, root: &Hash, data: &[u8]) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder)?;
    let path = folder.join(hex::encode(root));
    let temporary = path.with_extension("tmp");
    let mut file = std::fs::File::create(&temporary)?;
    file.write_all(data)?;
    file.sync_all()?;
    std::fs::rename(temporary, path)?;
    // The names too: the folder's, and its own if it was just made.
    for named in [Some(folder), folder.parent()].into_iter().flatten() {
        std::fs::File::open(named)?.sync_all()?;
    }
    Ok(())
}

/// The lists in a folder, each with the root that names it.
fn files(folder: &Path) -> io::Result<Vec<(PathBuf, Hash)>> {
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let mut root = [0; 32];
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| hex::decode_to_slice(name, &mut root).is_ok())
        {
            out.push((path, root));
        }
    }
    Ok(out)
}

/// Removes the oldest lists beyond `most`.
fn evict(folder: &Path, most: usize) -> io::Result<()> {
    let mut found: Vec<(SystemTime, PathBuf)> = Vec::new();
    for (path, _) in files(folder)? {
        found.push((std::fs::metadata(&path)?.modified()?, path));
    }
    found.sort();
    let surplus = found.len().saturating_sub(most);
    for (_, path) in found.into_iter().take(surplus) {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::LEAF_BYTES;
    use crate::store::Limits;
    use std::collections::HashMap;

    const ALICE: TenantKey = [1; 32];

    fn open(dir: &Path) -> (Arc<Store>, Arc<Records>) {
        let limits = Limits {
            quota_bytes: 1 << 30,
            min_blob_bytes: 1,
            max_blob_bytes: 1 << 20,
            tenants: HashMap::from([(ALICE, 1 << 30)]),
            grant_keys: HashMap::new(),
        };
        let store = Store::open(&dir.join("store"), limits).unwrap();
        let records = Records::open(&dir.join("commitments"), Arc::clone(&store));
        (store, records)
    }

    async fn put(store: &Arc<Store>, seed: u8) -> Hash {
        let data: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8 ^ seed).collect();
        let id = merkle::root(&[merkle::leaf_hash(&data)]).unwrap();
        assert!(data.len() < LEAF_BYTES);
        let mut upload = store.begin_put(ALICE, id, data.len() as u64).await.unwrap();
        upload.write(&data).await.unwrap();
        upload.commit().await.unwrap();
        id
    }

    #[tokio::test]
    async fn an_accepted_list_holds_its_blobs_until_it_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let (store, records) = open(dir.path());
        let ids = [put(&store, 1).await, put(&store, 2).await];
        let terms = records.record(&ALICE, &ids).await.unwrap();
        assert_eq!(terms.leaves, 6);

        // Recorded is not accepted.
        assert!(matches!(
            records.sums(&ALICE, &terms.root),
            Err(RecordError::Unknown)
        ));
        assert!(matches!(
            records.accept(&ALICE, &terms.root, terms.leaves + 1).await,
            Err(RecordError::Terms)
        ));
        assert!(matches!(
            records.accept(&ALICE, &[9; 32], terms.leaves).await,
            Err(RecordError::Unknown)
        ));
        records
            .accept(&ALICE, &terms.root, terms.leaves)
            .await
            .unwrap();
        assert!(matches!(
            store.delete(&ALICE, &ids[0]),
            Err(StoreError::Committed)
        ));

        // A restart holds them again.
        drop((store, records));
        let (store, records) = open(dir.path());
        assert_eq!(
            records.sums(&ALICE, &terms.root).unwrap().commitment(),
            terms
        );
        assert!(matches!(
            store.delete(&ALICE, &ids[1]),
            Err(StoreError::Committed)
        ));

        records.keep(&ALICE, &[terms.root]).unwrap();
        assert!(store.delete(&ALICE, &ids[0]).is_err());
        records.keep(&ALICE, &[]).unwrap();
        assert!(store.delete(&ALICE, &ids[0]).unwrap());
    }

    #[tokio::test]
    async fn a_damaged_list_stops_nothing_and_is_taken_again() {
        let dir = tempfile::tempdir().unwrap();
        let (store, records) = open(dir.path());
        let id = put(&store, 1).await;
        let other = put(&store, 2).await;
        let terms = records.record(&ALICE, &[id]).await.unwrap();
        let kept = records.record(&ALICE, &[other]).await.unwrap();
        for terms in [terms, kept] {
            records
                .accept(&ALICE, &terms.root, terms.leaves)
                .await
                .unwrap();
        }
        // What a power cut may leave, and something that is not a file at all.
        let accepted = records.folder(ACCEPTED, &ALICE);
        std::fs::write(accepted.join(hex::encode(terms.root)), []).unwrap();
        std::fs::create_dir(accepted.join(hex::encode([8; 32]))).unwrap();

        drop((store, records));
        let (store, records) = open(dir.path());
        assert!(records.sums(&ALICE, &terms.root).is_err());
        assert!(matches!(
            store.delete(&ALICE, &other),
            Err(StoreError::Committed)
        ));
        records
            .accept(&ALICE, &terms.root, terms.leaves)
            .await
            .unwrap();
        assert_eq!(
            records.sums(&ALICE, &terms.root).unwrap().commitment(),
            terms
        );
        assert!(matches!(
            store.delete(&ALICE, &id),
            Err(StoreError::Committed)
        ));
    }

    #[tokio::test]
    async fn a_list_is_bounded_and_names_stored_blobs_once() {
        let dir = tempfile::tempdir().unwrap();
        let (store, records) = open(dir.path());
        let id = put(&store, 1).await;
        for list in [vec![], vec![id, id]] {
            assert!(matches!(
                records.record(&ALICE, &list).await,
                Err(RecordError::BlobList)
            ));
        }
        assert!(records.record(&ALICE, &[[7; 32]]).await.is_err());

        // A blob deleted after its list was recorded is not committed to.
        let terms = records.record(&ALICE, &[id]).await.unwrap();
        assert!(store.delete(&ALICE, &id).unwrap());
        assert!(records
            .accept(&ALICE, &terms.root, terms.leaves)
            .await
            .is_err());
    }
}
