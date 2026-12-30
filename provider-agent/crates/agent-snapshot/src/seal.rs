//! Streaming sealer (ADR-057 §3.2, Amendment 1 §B–C). Bytes written to a
//! SealWriter become 4 KiB blocks; each block is hashed into the content tree
//! and sealed; every 256 sealed blocks are handed to a ChunkSink. Memory is one
//! chunk buffer, one block, and a merkle stack of at most 64 hashes.

use crate::archive::ArchiveError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::io::{self, Write};

pub const BLOCK_SIZE: usize = 4096;
pub const BLOCKS_PER_CHUNK: usize = 256;
const TAG_LEN: usize = 16;
pub const SEALED_BLOCK: usize = BLOCK_SIZE + TAG_LEN;
const DOMAIN_LEAF: &[u8] = b"openinfra-snapshot-leaf-v1\0";
const DOMAIN_NODE: &[u8] = b"openinfra-snapshot-node-v1\0";
const DOMAIN_ROOT: &[u8] = b"openinfra-snapshot-root-v1\0";
const DOMAIN_AAD: &[u8] = b"openinfra-snapshot-block-v1\0";
const DOMAIN_KEY: &[u8] = b"openinfra-snapshot-block-key-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkInfo {
    pub index: u32,
    pub digest: [u8; 32],
    pub len: u64,
}

/// Receives each sealed chunk as it is complete. The bytes are valid only
/// during the call.
pub trait ChunkSink {
    fn chunk(&mut self, info: ChunkInfo, ciphertext: &[u8]) -> Result<(), ArchiveError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub stream_len: u64,
    pub content_root: [u8; 32],
    pub pass_salt: [u8; 32],
    pub chunks: Vec<ChunkInfo>,
}

/// Merkle stack: pending subtree roots of strictly decreasing height.
#[derive(Default)]
struct MerkleStack {
    stack: Vec<(u32, [u8; 32])>, // (height, hash)
}

impl MerkleStack {
    fn push_leaf(&mut self, h: [u8; 32]) {
        let mut cur = (0u32, h);
        while let Some(&(height, top)) = self.stack.last() {
            if height != cur.0 {
                break;
            }
            self.stack.pop();
            cur = (cur.0 + 1, node(&top, &cur.1));
        }
        self.stack.push(cur);
    }

    /// Folds the stack right to left, which matches the pairwise rule with an
    /// odd node promoted (Amendment 1 §B).
    fn root(mut self) -> [u8; 32] {
        let Some((_, mut acc)) = self.stack.pop() else {
            return [0u8; 32];
        };
        while let Some((_, left)) = self.stack.pop() {
            acc = node(&left, &acc);
        }
        acc
    }
}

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

fn aad(id: &[u8; 32], index: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(DOMAIN_AAD.len() + 32 + 8);
    a.extend_from_slice(DOMAIN_AAD);
    a.extend_from_slice(id);
    a.extend_from_slice(&index.to_le_bytes());
    a
}

fn io_err(what: &'static str) -> ArchiveError {
    ArchiveError::Io(io::Error::other(what))
}

/// One pass of sealing. `pass_salt` must be fresh for every pass, and one
/// DEK with one snapshot ID must not seal two passes (Amendment 1 §C).
pub struct SealWriter<'a> {
    aead: ChaCha20Poly1305,
    /// The per-pass block key, wiped when the writer is dropped. Never read.
    #[allow(dead_code)]
    key: zeroize::Zeroizing<[u8; 32]>,
    id: [u8; 32],
    block: [u8; BLOCK_SIZE],
    filled: usize,
    next_block: u64,
    chunk_buf: Vec<u8>,
    chunks: Vec<ChunkInfo>,
    tree: MerkleStack,
    stream_len: u64,
    pass_salt: [u8; 32],
    sink: &'a mut dyn ChunkSink,
    /// Bytes of block buffering, fixed at construction (used to show the bound).
    buffer_bytes: usize,
}

impl<'a> SealWriter<'a> {
    pub fn new(
        dek: &[u8; 32],
        id: [u8; 32],
        pass_salt: [u8; 32],
        sink: &'a mut dyn ChunkSink,
    ) -> Result<Self, ArchiveError> {
        let mut info = Vec::with_capacity(DOMAIN_KEY.len() + 32);
        info.extend_from_slice(DOMAIN_KEY);
        info.extend_from_slice(&id);
        let hk = Hkdf::<Sha256>::new(Some(&pass_salt), dek);
        let mut key = [0u8; 32];
        hk.expand(&info, &mut key).map_err(|_| io_err("hkdf"))?;
        zeroize::Zeroize::zeroize(&mut info);
        let chunk_buf = Vec::with_capacity(BLOCKS_PER_CHUNK * SEALED_BLOCK);
        let buffer_bytes = chunk_buf.capacity() + BLOCK_SIZE;
        Ok(Self {
            aead: ChaCha20Poly1305::new((&key).into()),
            key: zeroize::Zeroizing::new(key),
            id,
            block: [0u8; BLOCK_SIZE],
            filled: 0,
            next_block: 0,
            chunk_buf,
            chunks: Vec::new(),
            tree: MerkleStack::default(),
            stream_len: 0,
            pass_salt,
            sink,
            buffer_bytes,
        })
    }

    /// Bytes of buffering this writer holds, fixed at construction.
    pub fn buffer_bytes(&self) -> usize {
        self.buffer_bytes
    }

    fn seal_block(&mut self) -> Result<(), ArchiveError> {
        let idx = self.next_block;
        self.tree.push_leaf(leaf(idx, &self.block));
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&idx.to_le_bytes());
        let sealed = self
            .aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &self.block,
                    aad: &aad(&self.id, idx),
                },
            )
            .map_err(|_| io_err("seal"))?;
        self.chunk_buf.extend_from_slice(&sealed);
        self.next_block += 1;
        self.filled = 0;
        self.block = [0u8; BLOCK_SIZE];
        if self.chunk_buf.len() == BLOCKS_PER_CHUNK * SEALED_BLOCK {
            self.flush_chunk()?;
        }
        Ok(())
    }

    fn flush_chunk(&mut self) -> Result<(), ArchiveError> {
        if self.chunk_buf.is_empty() {
            return Ok(());
        }
        let digest: [u8; 32] = Sha256::digest(&self.chunk_buf).into();
        let info = ChunkInfo {
            index: self.chunks.len() as u32,
            digest,
            len: self.chunk_buf.len() as u64,
        };
        self.sink.chunk(info, &self.chunk_buf)?;
        self.chunks.push(info);
        self.chunk_buf.clear();
        Ok(())
    }

    /// Ends the pass: pads and seals the last partial block, flushes the last
    /// chunk, and returns the summary.
    pub fn finish(mut self) -> Result<Summary, ArchiveError> {
        if self.stream_len == 0 {
            return Err(io_err("empty stream"));
        }
        if self.filled > 0 {
            // The rest of the block is already zero (Amendment 1 §B).
            self.seal_block()?;
        }
        self.flush_chunk()?;
        let mut h = Sha256::new();
        h.update(DOMAIN_ROOT);
        h.update(self.tree.root());
        h.update(self.stream_len.to_le_bytes());
        Ok(Summary {
            stream_len: self.stream_len,
            content_root: h.finalize().into(),
            pass_salt: self.pass_salt,
            chunks: self.chunks,
        })
    }
}

impl Write for SealWriter<'_> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        while !buf.is_empty() {
            let take = (BLOCK_SIZE - self.filled).min(buf.len());
            self.block[self.filled..self.filled + take].copy_from_slice(&buf[..take]);
            self.filled += take;
            self.stream_len += take as u64;
            buf = &buf[take..];
            if self.filled == BLOCK_SIZE {
                self.seal_block()
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A sink that keeps every chunk in memory. Only for tests and for callers
/// that need the whole ciphertext at once.
#[derive(Default)]
pub struct CollectingSink {
    pub chunks: Vec<Vec<u8>>,
}

impl ChunkSink for CollectingSink {
    fn chunk(&mut self, _info: ChunkInfo, ciphertext: &[u8]) -> Result<(), ArchiveError> {
        self.chunks.push(ciphertext.to_vec());
        Ok(())
    }
}
