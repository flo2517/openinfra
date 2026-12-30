//! The storage node of a Provider Agent (ADR-068, slice 1 of issue #58).
//!
//! A tenant's client connects directly to the node over TLS 1.3 with both sides
//! authenticated by Ed25519 keys, and stores, reads, audits and deletes blobs.
//! A blob is ciphertext the node cannot open: encryption, key wrapping and the
//! object index all stay on the tenant's machine (ADR-068 §4 and §5).
//!
//! - [`merkle`]: the blob identifier and the audit paths;
//! - [`store`]: the files on disk, the quotas, the atomic writes;
//! - [`service`]: the `openinfra.storage.v1` gRPC service;
//! - [`grant`]: the read grant of another reader (ADR-068 Amendment 1);
//! - [`write`]: the write grant of an Agent that stores a lease's logs
//!   (ADR-068 Amendment 2);
//! - [`server`]: the listener and its TLS policy;
//! - [`challenge`] and [`attend`]: the proofs a validator asks for (ADR-080).
//!
//! The node **promises no retention**. It takes no payment and serves only the
//! tenant keys its operator lists, and the readers and writers those tenants
//! grant.

pub mod answers;
pub mod attend;
mod books;
pub mod challenge;
pub mod client;
pub mod commitments;
pub mod grant;
pub mod lease;
mod limit;
pub mod merkle;
pub mod reader;
mod readers;
pub mod server;
pub mod service;
pub mod store;
pub mod write;

// The generated server trait returns `tonic::Status`, an external type.
#[allow(clippy::result_large_err)]
pub mod storagev1 {
    tonic::include_proto!("openinfra.storage.v1");
}

/// The smallest blob a node accepts: the smallest object of ADR-068 §4, 64 KiB
/// of padded plaintext in one chunk with its 16-byte tag.
pub const MIN_BLOB_BYTES: u64 = 64 * 1024 + 16;

/// The largest blob slice 1 accepts: 256 MiB of plaintext (ADR-068 §4), cut
/// into chunks of 1 MiB minus 16 bytes, each with its 16-byte tag.
pub const MAX_BLOB_BYTES: u64 = {
    let plaintext = 256 * 1024 * 1024u64;
    let chunk = merkle::LEAF_BYTES as u64 - 16;
    plaintext + plaintext.div_ceil(chunk) * 16
};
