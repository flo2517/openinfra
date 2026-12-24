//! ADR-080: what a node computes to answer a validator's challenge, and the
//! check of an answer. The Go package `pkg/storagechallenge` computes the same
//! and documents the encodings; `sdk/vectors/storage-challenge.json` pins both.

use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::merkle::{self, Hash};

/// The size of every leaf of a challenge tree but the last.
pub const LEAF_BYTES: usize = 4 * 1024;
/// The fewest leaves one validator asks for.
pub const MIN_SAMPLES: usize = 200;
/// The fewest it asks of each commitment.
pub const SAMPLES_EACH: usize = 13;
/// The most commitments a node holds at once.
pub const MAX_COMMITMENTS: usize = 256;
const MAX_DEPTH: usize = 64;

/// The challenge tree of one blob.
#[derive(Clone)]
pub struct Blob {
    pub id: Hash,
    leaves: Vec<Hash>,
}

impl Blob {
    /// The tree of the sealed bytes of the blob `id`. `None` for no bytes.
    pub fn new(id: Hash, data: &[u8]) -> Option<Self> {
        Self::from_leaves(id, data.chunks(LEAF_BYTES).map(merkle::leaf_hash).collect())
    }

    /// The same from the leaf hashes, which a node keeps beside its blobs.
    pub fn from_leaves(id: Hash, leaves: Vec<Hash>) -> Option<Self> {
        (!leaves.is_empty()).then_some(Self { id, leaves })
    }

    pub fn root(&self) -> Hash {
        // A blob has a leaf, so it has a root.
        merkle::root(&self.leaves).unwrap_or_default()
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaves.len() as u64
    }
}

/// What the chain records: the sum of a commitment tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub root: Hash,
    pub leaves: u64,
}

/// One sibling on the way from an entry to the commitment root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub hash: Hash,
    pub leaves: u64,
    /// The sibling is on the left.
    pub left: bool,
}

fn entry(root: &Hash, leaves: u64) -> Commitment {
    let mut hasher = Sha256::new();
    hasher.update(b"openinfra-storage-commitment-entry-v1");
    hasher.update(root);
    hasher.update(leaves.to_le_bytes());
    Commitment {
        root: hasher.finalize().into(),
        leaves,
    }
}

/// `None` if the two counts do not fit in a `u64`.
fn join(left: &Commitment, right: &Commitment) -> Option<Commitment> {
    let mut hasher = Sha256::new();
    hasher.update(b"openinfra-storage-commitment-node-v1");
    for side in [left, right] {
        hasher.update(side.root);
        hasher.update(side.leaves.to_le_bytes());
    }
    Some(Commitment {
        root: hasher.finalize().into(),
        leaves: left.leaves.checked_add(right.leaves)?,
    })
}

fn sum(entries: &[Commitment]) -> Option<Commitment> {
    match entries {
        [] => None,
        [only] => Some(*only),
        _ => {
            let (left, right) = entries.split_at(merkle::split(entries.len()));
            join(&sum(left)?, &sum(right)?)
        }
    }
}

/// The commitment tree of one tenant's blobs on one node.
pub struct Tree {
    blobs: Vec<Blob>,
    entries: Vec<Commitment>,
    commitment: Commitment,
}

/// Where the proof of one leaf of a commitment comes from.
#[derive(Debug, PartialEq, Eq)]
pub struct Proof {
    /// The blob that holds the leaf, and the leaf's place in it: what the node
    /// reads from its disk.
    pub blob_id: Hash,
    pub local: u64,
    /// From the leaf to the blob's challenge root.
    pub blob_path: Vec<Hash>,
    pub blob_leaves: u64,
    /// From the blob's entry to the commitment root.
    pub path: Vec<Step>,
}

impl Tree {
    /// Sorts the blobs by id. `None` for no blob or a blob listed twice.
    pub fn new(mut blobs: Vec<Blob>) -> Option<Self> {
        blobs.sort_by_key(|blob| blob.id);
        if blobs.windows(2).any(|pair| pair[0].id == pair[1].id) {
            return None;
        }
        let entries: Vec<Commitment> = blobs
            .iter()
            .map(|blob| entry(&blob.root(), blob.leaf_count()))
            .collect();
        let commitment = sum(&entries)?;
        Some(Self {
            blobs,
            entries,
            commitment,
        })
    }

    pub fn commitment(&self) -> Commitment {
        self.commitment
    }

    /// The proof of leaf `index`, counted across the blobs in order. `None` past
    /// the end.
    pub fn prove(&self, mut index: u64) -> Option<Proof> {
        if index >= self.commitment.leaves {
            return None;
        }
        let (mut blobs, mut entries) = (&self.blobs[..], &self.entries[..]);
        let mut path = Vec::new();
        while entries.len() > 1 {
            let k = merkle::split(entries.len());
            let (left, right) = (sum(&entries[..k])?, sum(&entries[k..])?);
            let onto_left = index < left.leaves;
            let sibling = if onto_left { right } else { left };
            path.push(Step {
                hash: sibling.root,
                leaves: sibling.leaves,
                left: !onto_left,
            });
            if onto_left {
                (blobs, entries) = (&blobs[..k], &entries[..k]);
            } else {
                index -= left.leaves;
                (blobs, entries) = (&blobs[k..], &entries[k..]);
            }
        }
        path.reverse();
        let blob = blobs.first()?;
        Some(Proof {
            blob_id: blob.id,
            local: index,
            blob_path: merkle::path(&blob.leaves, usize::try_from(index).ok()?)?,
            blob_leaves: blob.leaf_count(),
            path,
        })
    }
}

impl Commitment {
    /// Whether `leaf`, with the two paths, is leaf `index` of this commitment.
    pub fn verify(
        &self,
        index: u64,
        leaf: &[u8],
        blob_path: &[Hash],
        blob_leaves: u64,
        path: &[Step],
    ) -> bool {
        if blob_leaves == 0 || path.len() > MAX_DEPTH || blob_path.len() > MAX_DEPTH {
            return false;
        }
        // The counts on the way up say where the entry begins. The root commits
        // to every one of them, and to the side of each.
        let (mut before, mut total) = (0u64, blob_leaves);
        for step in path {
            total = match total.checked_add(step.leaves) {
                Some(total) if step.leaves > 0 => total,
                _ => return false,
            };
            if step.left {
                // No larger than `total`.
                before = before.saturating_add(step.leaves);
            }
        }
        let Some(local) = index.checked_sub(before) else {
            return false;
        };
        if total != self.leaves || local >= blob_leaves {
            return false;
        }
        if leaf.is_empty()
            || leaf.len() > LEAF_BYTES
            || (local < blob_leaves - 1 && leaf.len() != LEAF_BYTES)
        {
            return false;
        }
        let Some(root) = merkle::root_from_path(leaf, local, blob_leaves, blob_path) else {
            return false;
        };
        let mut at = entry(&root, blob_leaves);
        for step in path {
            let sibling = Commitment {
                root: step.hash,
                leaves: step.leaves,
            };
            let joined = if step.left {
                join(&sibling, &at)
            } else {
                join(&at, &sibling)
            };
            let Some(joined) = joined else { return false };
            at = joined;
        }
        at == *self
    }
}

/// What one validator asks of one node in one round.
pub struct Challenge {
    /// Genesis and round seed, from the chain.
    pub genesis: Hash,
    pub seed: Hash,
    /// Account ids.
    pub node: Hash,
    pub validator: Hash,
    /// The validator's own, fresh and random.
    pub nonce: Hash,
}

impl Challenge {
    /// The leaves asked for, as (position in `commitments`, leaf). The
    /// commitments are the node's in force, ordered by tenant account id.
    /// `None` for none, too many, or an empty one.
    pub fn samples(&self, commitments: &[Commitment]) -> Option<Vec<(usize, u64)>> {
        if commitments.is_empty() || commitments.len() > MAX_COMMITMENTS {
            return None;
        }
        (0..MIN_SAMPLES.max(SAMPLES_EACH * commitments.len()))
            .map(|j| {
                let at = j % commitments.len();
                let mut hasher = Sha256::new();
                hasher.update(b"openinfra-storage-challenge-v1");
                for part in [
                    &self.genesis,
                    &self.seed,
                    &self.node,
                    &self.validator,
                    &self.nonce,
                ] {
                    hasher.update(part);
                }
                hasher.update(u32::try_from(j).ok()?.to_le_bytes());
                let digest: Hash = hasher.finalize().into();
                let drawn = u64::from_le_bytes(digest[..8].try_into().ok()?);
                Some((at, drawn.checked_rem(commitments[at].leaves)?))
            })
            .collect()
    }
}

/// How long a node has to answer `samples`: 10 seconds for each MiB of leaves
/// asked, a part counting whole.
pub fn deadline(samples: usize) -> Duration {
    Duration::from_secs(10 * samples.div_ceil((1 << 20) / LEAF_BYTES) as u64)
}
