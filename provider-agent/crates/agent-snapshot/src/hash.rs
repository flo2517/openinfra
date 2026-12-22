//! Content hashes of ADR-057 §3.2 (Amendment 1 §B).

use sha2::{Digest, Sha256};

pub const BLOCK_SIZE: usize = 4096;
const DOMAIN_LEAF: &[u8] = b"openinfra-snapshot-leaf-v1\0";
const DOMAIN_NODE: &[u8] = b"openinfra-snapshot-node-v1\0";
const DOMAIN_ROOT: &[u8] = b"openinfra-snapshot-root-v1\0";

fn leaf(index: u64, block: &[u8; BLOCK_SIZE]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_LEAF);
    h.update(index.to_le_bytes());
    h.update(block);
    h.finalize().into()
}

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_NODE);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// Folds the leaves pairwise; an odd node is promoted unchanged.
fn tree_root(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    if level.is_empty() {
        return [0u8; 32];
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(node(&level[i], &level[i + 1]));
            i += 2;
        }
        if level.len() % 2 == 1 {
            next.push(level[level.len() - 1]);
        }
        level = next;
    }
    level[0]
}

/// Content root of a plaintext ARCHIVE_V1 stream. The last block is zero-padded.
pub fn content_root(stream: &[u8]) -> [u8; 32] {
    let mut leaves = Vec::with_capacity(stream.len() / BLOCK_SIZE + 1);
    for (i, chunk) in stream.chunks(BLOCK_SIZE).enumerate() {
        let mut block = [0u8; BLOCK_SIZE];
        block[..chunk.len()].copy_from_slice(chunk);
        leaves.push(leaf(i as u64, &block));
    }
    let tree = tree_root(leaves);
    let mut h = Sha256::new();
    h.update(DOMAIN_ROOT);
    h.update(tree);
    h.update((stream.len() as u64).to_le_bytes());
    h.finalize().into()
}
