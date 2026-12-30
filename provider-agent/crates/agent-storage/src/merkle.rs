//! The blob identifier: the Merkle tree hash of RFC 6962 §2.1 (SHA-256, leaf
//! prefix 0x00, node prefix 0x01) over the blob cut into 1 MiB leaves.
//!
//! `testdata/merkle_vectors.json` pins it. The Go client reads the same file.

use sha2::{Digest, Sha256};

/// The size of every leaf but the last.
pub const LEAF_BYTES: usize = 1024 * 1024;

/// A SHA-256 output: a leaf hash, a node hash or a blob identifier.
pub type Hash = [u8; 32];

pub fn leaf_hash(leaf: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(leaf);
    hasher.finalize().into()
}

fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// The number of leaves of a blob of `size` bytes.
pub fn leaf_count(size: u64) -> u64 {
    size.div_ceil(LEAF_BYTES as u64)
}

/// The largest power of two smaller than `n` (RFC 6962's split point). `n` is
/// at least 2.
pub(crate) fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// The tree hash of a non-empty list of leaf hashes. `None` for an empty list:
/// an empty blob is refused everywhere, so it has no identifier.
pub fn root(leaves: &[Hash]) -> Option<Hash> {
    match leaves {
        [] => None,
        [only] => Some(*only),
        _ => {
            let (left, right) = leaves.split_at(split(leaves.len()));
            Some(node_hash(&root(left)?, &root(right)?))
        }
    }
}

/// The inclusion path of leaf `index`, from the leaf up (RFC 6962 §2.1.1).
/// `None` if the index is out of range.
pub fn path(leaves: &[Hash], index: usize) -> Option<Vec<Hash>> {
    if index >= leaves.len() {
        return None;
    }
    if leaves.len() == 1 {
        return Some(Vec::new());
    }
    let k = split(leaves.len());
    let (left, right) = leaves.split_at(k);
    let (mut below, sibling) = if index < k {
        (path(left, index)?, root(right)?)
    } else {
        (path(right, index - k)?, root(left)?)
    };
    below.push(sibling);
    Some(below)
}

/// The number of nodes on each level of an `n`-leaf tree, leaves first and
/// root last. Empty for an empty tree.
pub fn level_sizes(n: usize) -> impl Iterator<Item = usize> {
    std::iter::successors((n > 0).then_some(n), |len| {
        (*len > 1).then(|| len.div_ceil(2))
    })
}

/// A whole tree held in memory, for many paths over the same leaves: each then
/// costs no hashing, where [`path`] hashes the rest of the tree again.
pub struct Tree {
    /// The leaf hashes first, the root last. A node with no sibling is carried
    /// up as it is, which gives RFC 6962's tree.
    levels: Vec<Vec<Hash>>,
}

impl Tree {
    /// `None` for an empty list, as [`root`].
    pub fn new(leaves: Vec<Hash>) -> Option<Self> {
        if leaves.is_empty() {
            return None;
        }
        let mut levels = vec![leaves];
        while let Some(below) = levels.last().filter(|level| level.len() > 1) {
            let above = below
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => node_hash(left, right),
                    _ => pair[0],
                })
                .collect();
            levels.push(above);
        }
        Some(Self { levels })
    }

    /// Every level, leaves first, as one string of hashes: the form
    /// [`level_sizes`] reads back.
    pub fn concat(&self) -> Vec<u8> {
        self.levels.iter().flatten().flatten().copied().collect()
    }

    /// What [`path`] gives for the same leaves.
    pub fn path(&self, index: usize) -> Option<Vec<Hash>> {
        if index >= self.levels[0].len() {
            return None;
        }
        let mut at = index;
        let mut path = Vec::with_capacity(self.levels.len());
        for level in &self.levels {
            if let Some(sibling) = level.get(at ^ 1) {
                path.push(*sibling);
            }
            at >>= 1;
        }
        Some(path)
    }
}

/// Checks that `leaf` is leaf `index` of the `count`-leaf tree named `id`. The
/// client supplies `count` from its own index, never from the node.
pub fn verify(id: &Hash, leaf: &[u8], index: u64, count: u64, path: &[Hash]) -> bool {
    root_from_path(leaf, index, count, path).as_ref() == Some(id)
}

/// The root of the `count`-leaf tree in which `leaf` is leaf `index` and `path`
/// its inclusion path (RFC 9162 §2.1.3.2). `None` for a path that is not the
/// shape of that place in such a tree. `count` comes from whoever checks, or
/// from something the root commits to.
pub fn root_from_path(leaf: &[u8], index: u64, count: u64, path: &[Hash]) -> Option<Hash> {
    if index >= count {
        return None;
    }
    let (mut position, mut last) = (index, count - 1);
    let mut hash = leaf_hash(leaf);
    for sibling in path {
        if last == 0 {
            return None;
        }
        if position & 1 == 1 || position == last {
            hash = node_hash(sibling, &hash);
            while position & 1 == 0 && position != 0 {
                position >>= 1;
                last >>= 1;
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        position >>= 1;
        last >>= 1;
    }
    (last == 0).then_some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> (Vec<Vec<u8>>, Vec<Hash>) {
        let data: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; 3]).collect();
        let hashes = data.iter().map(|leaf| leaf_hash(leaf)).collect();
        (data, hashes)
    }

    #[test]
    fn every_leaf_of_every_tree_up_to_33_leaves_verifies_and_nothing_else_does() {
        for n in 1..=33usize {
            let (data, hashes) = leaves(n);
            let id = root(&hashes).unwrap();
            for (i, leaf) in data.iter().enumerate() {
                let proof = path(&hashes, i).unwrap();
                let (at, count) = (i as u64, n as u64);
                assert!(verify(&id, leaf, at, count, &proof), "{i}/{n}");
                assert!(!verify(&id, b"other", at, count, &proof), "{i}/{n}");
                if n > 1 {
                    let other = (i + 1) % n;
                    assert!(!verify(&id, leaf, other as u64, count, &proof));
                    assert!(!verify(&id, &data[i], at, count, &proof[..proof.len() - 1]));
                }
                let mut longer = proof.clone();
                longer.push([0; 32]);
                assert!(!verify(&id, leaf, at, count, &longer));
            }
            assert!(path(&hashes, n).is_none());
        }
    }

    #[test]
    fn a_held_tree_gives_the_same_root_and_paths() {
        assert!(Tree::new(Vec::new()).is_none());
        for n in 1..=70usize {
            let (_, hashes) = leaves(n);
            let tree = Tree::new(hashes.clone()).unwrap();
            assert_eq!(tree.levels.last().unwrap()[..], [root(&hashes).unwrap()]);
            let sizes: Vec<usize> = tree.levels.iter().map(Vec::len).collect();
            assert_eq!(level_sizes(n).collect::<Vec<_>>(), sizes);
            assert_eq!(tree.concat().len(), 32 * sizes.iter().sum::<usize>());
            for i in 0..=n {
                assert_eq!(tree.path(i), path(&hashes, i), "{i}/{n}");
            }
        }
    }

    #[test]
    fn an_empty_tree_has_no_identifier() {
        assert_eq!(root(&[]), None);
    }

    #[test]
    fn shared_vectors() {
        let file: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/merkle_vectors.json")).unwrap();
        assert_eq!(file["leaf_bytes"].as_u64(), Some(LEAF_BYTES as u64));
        let vectors = file["vectors"].as_array().unwrap();
        assert!(!vectors.is_empty());
        for vector in vectors {
            let size = vector["size"].as_u64().unwrap() as usize;
            // The blob of a vector is the bytes i mod 251, for i below size.
            let blob: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let hashes: Vec<Hash> = blob.chunks(LEAF_BYTES).map(leaf_hash).collect();
            let id = root(&hashes).unwrap();
            assert_eq!(hex::encode(id), vector["blob_id"].as_str().unwrap());
            let index = vector["path_index"].as_u64().unwrap() as usize;
            let proof: Vec<String> = path(&hashes, index)
                .unwrap()
                .iter()
                .map(hex::encode)
                .collect();
            let expected: Vec<&str> = vector["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(proof, expected, "size {size}");
        }
    }
}
