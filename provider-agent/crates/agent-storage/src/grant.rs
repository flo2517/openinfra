//! ADR-068 Amendment 1: the read grant, by which a tenant lets one reader read
//! named blobs, read only, until a date.
//!
//! The tenant signs the encoded `ReadGrantBody` with the composite of its
//! storage key and an ML-DSA-65 key (ADR-050 §1). TLS here is Ed25519 only, so
//! the operator anchors the post-quantum half by listing the BLAKE2b-256 of the
//! composite public key beside the tenant. Nothing is stored for a grant but
//! the bytes it has served, in memory.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use agent_core::composite::{self, ParamSet};
use prost::Message;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::merkle::Hash;
use crate::storagev1::{ReadGrant, ReadGrantBody};
use crate::store::TenantKey;

/// The composite signature's surface context.
pub const CONTEXT: &str = "openinfra/storage-read-grant/v2";
/// A grant naming more blobs, or encoded larger, is refused.
pub const MAX_BLOBS: usize = 512;
pub const MAX_BODY_BYTES: usize = 32 * 1024;
/// The furthest ahead a grant may expire.
pub const MAX_LIFETIME_SECONDS: u64 = 31 * 24 * 60 * 60;
/// Under one grant a node serves at most this many times the bytes it names,
/// which leaves room for retries and for reading leaf by leaf.
pub const ALLOWANCE_FACTOR: u64 = 4;
/// Grants whose use is counted at once; beyond it a new grant is refused.
const MAX_COUNTED: usize = 4096;
/// Grants of one tenant counted at once, so that one does not fill the count.
const MAX_COUNTED_PER_TENANT: usize = 512;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GrantError {
    #[error("the read grant is malformed")]
    Malformed,
    #[error("the read grant is for another reader")]
    OtherReader,
    #[error("this node accepts no grant of this tenant under this key")]
    UnknownKey,
    #[error("the signature of the read grant does not verify")]
    BadSignature,
    #[error("the read grant has expired")]
    Expired,
    #[error("the read grant expires too far ahead")]
    TooLong,
    #[error("the read grant does not name this blob")]
    NotGranted,
    #[error("the read allowance of this grant is used up")]
    Exhausted,
    #[error("the node is counting too many grants")]
    TooMany,
}

impl GrantError {
    /// Whether no honest reader presents such a grant: the node closes the
    /// connection that did. Expiry, the blob list and the allowance can catch
    /// an honest one.
    pub fn is_forged(&self) -> bool {
        matches!(
            self,
            Self::Malformed | Self::OtherReader | Self::UnknownKey | Self::BadSignature
        )
    }
}

/// A grant that verified, for one blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Granted {
    /// Whose blob is read.
    pub tenant: TenantKey,
    /// The grant, whatever signature it came with.
    pub digest: Hash,
    pub not_after: u64,
    /// The chain and the lease the grant holds for.
    pub genesis: [u8; 32],
    pub lease: u64,
    /// The bytes the node may serve under it.
    pub allowance: u64,
}

/// A grant whose signature verified, before it is known whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    /// The Ed25519 half of the key that signed.
    pub signer: [u8; 32],
    /// The listed accounts whose grant key holds the grant's ML-DSA half.
    pub accounts: Vec<TenantKey>,
    /// The terms. `tenant` is nobody until [`Presented::of`] names it.
    granted: Granted,
}

impl Presented {
    pub fn genesis(&self) -> [u8; 32] {
        self.granted.genesis
    }

    pub fn lease(&self) -> u64 {
        self.granted.lease
    }

    /// The grant as one of `account`, if `account` is listed with a grant key
    /// that the ML-DSA half of this grant's key is part of.
    pub fn of(&self, account: &TenantKey) -> Option<Granted> {
        let mut granted = self.granted;
        granted.tenant = *account;
        self.accounts.contains(account).then_some(granted)
    }
}

/// Checks that `grant` lets `reader` read `blob` now. `keys` holds, per account
/// that may grant, the short id of the composite of that account's Ed25519 key
/// and its ML-DSA grant key; `now` is Unix seconds. After a change of key the
/// grant is signed by the new Ed25519 key and the same ML-DSA key (ADR-068
/// Amendment 5). That the signer signs for one of those accounts, and that the
/// lease runs, are the caller's to check.
pub fn check(
    grant: &ReadGrant,
    reader: &[u8; 32],
    blob: &Hash,
    keys: &HashMap<TenantKey, [u8; 32]>,
    now: u64,
) -> Result<Presented, GrantError> {
    let parameters = ParamSet::Composite65;
    if grant.body.len() > MAX_BODY_BYTES
        || grant.public_key.len() != parameters.public_key_size()
        || grant.signature.len() != parameters.signature_size()
    {
        return Err(GrantError::Malformed);
    }
    let body = ReadGrantBody::decode(grant.body.as_slice()).map_err(|_| GrantError::Malformed)?;
    let tenant: TenantKey = body
        .tenant_key
        .as_slice()
        .try_into()
        .map_err(|_| GrantError::Malformed)?;
    let genesis: [u8; 32] = body
        .genesis_hash
        .as_slice()
        .try_into()
        .map_err(|_| GrantError::Malformed)?;
    if body.blobs.len() > MAX_BLOBS {
        return Err(GrantError::Malformed);
    }
    // The cheap refusals come before the signatures.
    if body.reader_key.as_slice() != reader {
        return Err(GrantError::OtherReader);
    }
    if grant.public_key[..32] != tenant {
        return Err(GrantError::UnknownKey);
    }
    let accounts = crate::write::accounts_of_grant_key(&grant.public_key, keys);
    if accounts.is_empty() {
        return Err(GrantError::UnknownKey);
    }
    if now >= body.not_after_unix {
        return Err(GrantError::Expired);
    }
    if body.not_after_unix - now > MAX_LIFETIME_SECONDS {
        return Err(GrantError::TooLong);
    }
    if !body.blobs.iter().any(|granted| granted.blob_id == blob) {
        return Err(GrantError::NotGranted);
    }
    composite::verify(&grant.public_key, CONTEXT, &grant.body, &grant.signature)
        .map_err(|_| GrantError::BadSignature)?;
    let named = body
        .blobs
        .iter()
        .fold(0u64, |sum, granted| sum.saturating_add(granted.size_bytes));
    Ok(Presented {
        signer: tenant,
        accounts,
        granted: Granted {
            tenant: [0; 32],
            digest: Sha256::digest(&grant.body).into(),
            not_after: body.not_after_unix,
            genesis,
            lease: body.lease_id,
            allowance: named.saturating_mul(ALLOWANCE_FACTOR),
        },
    })
}

#[derive(Debug)]
struct Used {
    tenant: TenantKey,
    bytes: u64,
    not_after: u64,
}

/// The bytes served under each live grant. A restart forgets them; the expiry
/// still bounds the grant.
#[derive(Debug, Default)]
pub struct Allowances {
    used: Mutex<HashMap<Hash, Used>>,
}

impl Allowances {
    fn used(&self) -> MutexGuard<'_, HashMap<Hash, Used>> {
        self.used
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Counts `bytes` against the grant, or refuses them all.
    pub fn charge(&self, granted: &Granted, bytes: u64, now: u64) -> Result<(), GrantError> {
        let mut used = self.used();
        if !used.contains_key(&granted.digest) {
            used.retain(|_, entry| entry.not_after > now);
            let of_tenant = used
                .values()
                .filter(|entry| entry.tenant == granted.tenant)
                .count();
            if used.len() >= MAX_COUNTED || of_tenant >= MAX_COUNTED_PER_TENANT {
                return Err(GrantError::TooMany);
            }
        }
        let entry = used.entry(granted.digest).or_insert(Used {
            tenant: granted.tenant,
            bytes: 0,
            not_after: granted.not_after,
        });
        match entry.bytes.checked_add(bytes) {
            Some(total) if total <= granted.allowance => {
                entry.bytes = total;
                Ok(())
            }
            _ => Err(GrantError::Exhausted),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted(digest: u8, tenant: u8, not_after: u64, allowance: u64) -> Granted {
        Granted {
            tenant: [tenant; 32],
            digest: [digest; 32],
            not_after,
            genesis: [9; 32],
            lease: 7,
            allowance,
        }
    }

    #[test]
    fn a_grant_is_served_up_to_its_allowance() {
        let allowances = Allowances::default();
        let grant = granted(1, 1, 100, 10);
        allowances.charge(&grant, 6, 0).unwrap();
        assert_eq!(allowances.charge(&grant, 5, 0), Err(GrantError::Exhausted));
        allowances.charge(&grant, 4, 0).unwrap();
        assert_eq!(allowances.charge(&grant, 1, 0), Err(GrantError::Exhausted));
        // Another grant has its own.
        allowances.charge(&granted(2, 1, 100, 10), 10, 0).unwrap();
    }

    #[test]
    fn expired_grants_leave_the_count_and_one_tenant_cannot_fill_it() {
        let allowances = Allowances::default();
        let digest = |n: usize| {
            let mut digest = [0; 32];
            digest[..8].copy_from_slice(&(n as u64).to_be_bytes());
            digest
        };
        for n in 0..MAX_COUNTED_PER_TENANT {
            let grant = Granted {
                digest: digest(n),
                ..granted(0, 1, 100, 10)
            };
            allowances.charge(&grant, 1, 0).unwrap();
        }
        let one_more = granted(0xff, 1, 100, 10);
        assert_eq!(allowances.charge(&one_more, 1, 0), Err(GrantError::TooMany));
        allowances.charge(&granted(0xfe, 2, 100, 10), 1, 0).unwrap();
        // Once they have expired, their places are free.
        allowances
            .charge(&granted(0xfd, 1, 300, 10), 1, 200)
            .unwrap();
    }
}
