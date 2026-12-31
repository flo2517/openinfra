//! ADR-068 Amendment 2: the write grant, by which a tenant lets one Agent store
//! a lease's observation objects, up to a limit per day and in total.
//!
//! The body is a fixed layout, little-endian: `"OIWG"`, version 1, genesis
//! [32], lease u64, agent [32], streams u8, max day bytes u64, max total bytes
//! u64, expiry finalized height u64, node count u8, node accounts [32] each.
//! The tenant signs it with the composite of its storage key and an ML-DSA-65
//! key, whose BLAKE2b-256 the operator lists, as for a read grant.

use std::collections::HashMap;

use agent_core::composite::{self, ParamSet};
use thiserror::Error;

use crate::storagev1::WriteGrant;
use crate::store::TenantKey;

/// The composite signature's surface context.
pub const CONTEXT: &str = "openinfra/storage-write-grant/v1";
/// The most storage nodes a grant names: the replication factor.
pub const MAX_NODES: usize = 3;
/// A day, in finalized blocks of 3 seconds. Days are fixed windows of the
/// chain's height, so up to twice the day limit can cross a boundary.
pub const DAY_BLOCKS: u64 = 28_800;
/// How long after its lease's recorded end a grant still takes writes.
pub const END_MARGIN_BLOCKS: u64 = 1_200;

const MAGIC: &[u8; 4] = b"OIWG";
const VERSION: u8 = 1;
const STREAMS: [(&str, u8); 3] = [("stdout", 1), ("stderr", 2), ("metrics", 4)];
const SEGMENT_HEX: usize = 32;
const COUNTER_DIGITS: usize = 20;
const DIGEST_HEX: usize = 64;
/// The most bytes a provider key statement holds.
pub const MAX_STATEMENT_BYTES: u64 = 8 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WriteError {
    #[error("the write grant is malformed")]
    Malformed,
    #[error("the write grant is for another writer")]
    OtherWriter,
    #[error("the write grant does not name this node")]
    OtherNode,
    #[error("this node accepts no grant of this tenant under this key")]
    UnknownKey,
    #[error("the signature of the write grant does not verify")]
    BadSignature,
    #[error("the name is not one this grant covers")]
    Name,
    #[error("a provider key statement holds at most 8 KiB")]
    StatementSize,
}

impl WriteError {
    /// Whether no honest writer presents such a grant: the node closes the
    /// connection that did.
    pub fn is_forged(&self) -> bool {
        matches!(
            self,
            Self::Malformed | Self::OtherWriter | Self::UnknownKey | Self::BadSignature
        )
    }
}

/// The terms of a grant that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    /// Whose namespace and quota the writes go to.
    pub tenant: TenantKey,
    pub genesis: [u8; 32],
    pub lease: u64,
    /// The account of the Agent the writes come from. That its present key
    /// opened the connection is checked against the chain.
    pub agent: [u8; 32],
    pub streams: u8,
    pub max_day_bytes: u64,
    pub max_total_bytes: u64,
    pub expiry_height: u64,
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], WriteError> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(WriteError::Malformed)?;
        let head = *head;
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, WriteError> {
        Ok(self.take::<1>()?[0])
    }

    fn number(&mut self) -> Result<u64, WriteError> {
        Ok(u64::from_le_bytes(self.take()?))
    }
}

/// A grant body as it was signed, before any check against a node, a key or the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    pub genesis: [u8; 32],
    pub lease: u64,
    pub agent: [u8; 32],
    pub streams: u8,
    pub max_day_bytes: u64,
    pub max_total_bytes: u64,
    pub expiry_height: u64,
    /// The storage nodes the grant names: distinct, at most `MAX_NODES`.
    pub nodes: Vec<[u8; 32]>,
}

/// Decodes a grant body strictly: the magic, the version, every field, at most `MAX_NODES` distinct
/// nodes, a stream mask with only known bits, and no byte after the last node. The node and the
/// Agent both decode with this one function, so there is one reading of the signed bytes.
pub fn decode_body(bytes: &[u8]) -> Result<Body, WriteError> {
    let mut body = Reader(bytes);
    if &body.take::<4>()? != MAGIC || body.byte()? != VERSION {
        return Err(WriteError::Malformed);
    }
    let genesis = body.take()?;
    let lease = body.number()?;
    let agent: [u8; 32] = body.take()?;
    let streams = body.byte()?;
    let max_day_bytes = body.number()?;
    let max_total_bytes = body.number()?;
    let expiry_height = body.number()?;
    let count = usize::from(body.byte()?);
    if count > MAX_NODES || streams == 0 || streams & !0b111 != 0 {
        return Err(WriteError::Malformed);
    }
    let mut nodes: Vec<[u8; 32]> = Vec::with_capacity(count);
    for _ in 0..count {
        let named = body.take()?;
        // Distinct, so at most one is the lease's own provider.
        if nodes.contains(&named) {
            return Err(WriteError::Malformed);
        }
        nodes.push(named);
    }
    if !body.0.is_empty() {
        return Err(WriteError::Malformed);
    }
    Ok(Body {
        genesis,
        lease,
        agent,
        streams,
        max_day_bytes,
        max_total_bytes,
        expiry_height,
        nodes,
    })
}

/// A grant whose signature verified: the tenant that signed it and the decoded body. The Agent
/// uses it; whether the named node is this one, and whether the key is the tenant's, is the node's
/// check (see [`check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub tenant: TenantKey,
    pub body: Body,
}

/// Decodes a grant and checks its signature under the grant's own key. Used by the Agent before it
/// writes under a grant; the node runs the stricter [`check`] on top of the same decoding.
pub fn verify_grant(grant: &WriteGrant) -> Result<Verified, WriteError> {
    let parameters = ParamSet::Composite65;
    if grant.public_key.len() != parameters.public_key_size()
        || grant.signature.len() != parameters.signature_size()
    {
        return Err(WriteError::Malformed);
    }
    let tenant: TenantKey = grant.public_key[..32]
        .try_into()
        .map_err(|_| WriteError::Malformed)?;
    let body = decode_body(&grant.body)?;
    composite::verify(&grant.public_key, CONTEXT, &grant.body, &grant.signature)
        .map_err(|_| WriteError::BadSignature)?;
    Ok(Verified { tenant, body })
}

/// The listed accounts whose grant key has the ML-DSA half of `public_key`: the
/// short id of the account's key joined to that half is the listed one. The
/// Ed25519 half is not looked at.
pub(crate) fn accounts_of_grant_key(
    public_key: &[u8],
    keys: &HashMap<TenantKey, [u8; 32]>,
) -> Vec<TenantKey> {
    let mut listed_form = public_key.to_vec();
    keys.iter()
        .filter(|(account, id)| {
            listed_form[..32].copy_from_slice(*account);
            composite::short_id(&listed_form) == **id
        })
        .map(|(account, _)| *account)
        .collect()
}

/// A grant whose signature verified, before the chain says whose lease it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    /// The Ed25519 half of the key that signed.
    pub signer: [u8; 32],
    /// The listed accounts whose grant key holds the grant's ML-DSA half.
    accounts: Vec<TenantKey>,
    /// The terms. `tenant` is nobody until [`Presented::terms_of`] names it.
    pub terms: Terms,
}

impl Presented {
    /// The terms as a grant of `account`, if `account` is listed with a grant
    /// key that the ML-DSA half of this grant's key is part of.
    pub fn terms_of(&self, account: &TenantKey) -> Option<Terms> {
        self.accounts.contains(account).then(|| Terms {
            tenant: *account,
            ..self.terms.clone()
        })
    }
}

/// Checks that `grant` lets an Agent write on the node `node`, an account.
/// `keys` holds, per account that may grant, the short id of the composite of
/// that account's Ed25519 key and its ML-DSA grant key. After a change of key
/// the grant is signed by the new Ed25519 key and the same ML-DSA key
/// (ADR-068 Amendment 5). Whose lease it is, that the signer still signs for
/// that account, the writer, the expiry and the name are the caller's to check.
pub fn check(
    grant: &WriteGrant,
    node: &[u8; 32],
    keys: &HashMap<TenantKey, [u8; 32]>,
) -> Result<Presented, WriteError> {
    let parameters = ParamSet::Composite65;
    if grant.public_key.len() != parameters.public_key_size()
        || grant.signature.len() != parameters.signature_size()
    {
        return Err(WriteError::Malformed);
    }
    let signer: [u8; 32] = grant.public_key[..32]
        .try_into()
        .map_err(|_| WriteError::Malformed)?;
    let body = decode_body(&grant.body)?;
    // The cheap refusals come before the signatures.
    let accounts = accounts_of_grant_key(&grant.public_key, keys);
    if accounts.is_empty() {
        return Err(WriteError::UnknownKey);
    }
    if !body.nodes.contains(node) {
        return Err(WriteError::OtherNode);
    }
    composite::verify(&grant.public_key, CONTEXT, &grant.body, &grant.signature)
        .map_err(|_| WriteError::BadSignature)?;
    Ok(Presented {
        signer,
        accounts,
        terms: Terms {
            tenant: [0; 32],
            genesis: body.genesis,
            lease: body.lease,
            agent: body.agent,
            streams: body.streams,
            max_day_bytes: body.max_day_bytes,
            max_total_bytes: body.max_total_bytes,
            expiry_height: body.expiry_height,
        },
    })
}

/// A number written the one way the writer writes it.
pub(crate) fn lease_of(prefix: &str) -> Option<(u64, &str)> {
    let (lease, rest) = prefix.strip_prefix("observation/")?.split_once('/')?;
    let number: u64 = lease.parse().ok()?;
    (number.to_string() == lease).then_some((number, rest))
}

/// The rest of a provider key statement's name after the lease:
/// `provider-key/<20 digits>-<64 lowercase hex>.statement`.
fn is_statement(rest: &str) -> bool {
    rest.strip_prefix("provider-key/")
        .and_then(|leaf| leaf.strip_suffix(".statement"))
        .and_then(|leaf| leaf.split_once('-'))
        .is_some_and(|(height, digest)| {
            digits(height)
                && digest.len() == DIGEST_HEX
                && digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Checks the size a covered name announces: a provider key statement is small.
/// The other names are bounded by the grant's limits alone.
pub fn check_size(name: &str, size: u64) -> Result<(), WriteError> {
    match lease_of(name) {
        Some((_, rest)) if is_statement(rest) && size > MAX_STATEMENT_BYTES => {
            Err(WriteError::StatementSize)
        }
        _ => Ok(()),
    }
}

fn digits(text: &str) -> bool {
    text.len() == COUNTER_DIGITS && text.bytes().all(|b| b.is_ascii_digit())
}

/// Checks that `name` is an object the grant covers:
/// `observation/<lease>/<stream>/<segment>/<leaf>`, where the leaf is a batch,
/// `<20 digits>.sealed`, or a head, `head-<20 digits>-<20 digits|none>.head`.
/// A provider key statement is of no stream: any grant with a stream covers it,
/// and it counts in the same limits.
pub fn check_name(terms: &Terms, name: &str) -> Result<(), WriteError> {
    let allowed = || -> Option<bool> {
        let (lease, rest) = lease_of(name)?;
        if is_statement(rest) {
            return Some(lease == terms.lease && terms.streams != 0);
        }
        let mut parts = rest.split('/');
        let (stream, segment, leaf) = (parts.next()?, parts.next()?, parts.next()?);
        let bit = STREAMS.iter().find(|(known, _)| *known == stream)?.1;
        let segment_ok = segment.len() == SEGMENT_HEX
            && segment
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let leaf_ok = match leaf.strip_suffix(".sealed") {
            Some(sequence) => digits(sequence),
            None => leaf
                .strip_prefix("head-")
                .and_then(|leaf| leaf.strip_suffix(".head"))
                .and_then(|leaf| leaf.split_once('-'))
                .is_some_and(|(height, cover)| {
                    digits(height) && (cover == "none" || digits(cover))
                }),
        };
        Some(
            parts.next().is_none()
                && lease == terms.lease
                && terms.streams & bit != 0
                && segment_ok
                && leaf_ok,
        )
    };
    match allowed() {
        Some(true) => Ok(()),
        _ => Err(WriteError::Name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms() -> Terms {
        Terms {
            tenant: [0; 32],
            genesis: [0; 32],
            lease: 42,
            agent: [0; 32],
            streams: 0b001,
            max_day_bytes: 0,
            max_total_bytes: 0,
            expiry_height: 0,
        }
    }

    #[test]
    fn a_provider_key_statement_leaf_is_covered_with_a_stream_only() {
        let digest = "ab".repeat(32);
        let name = format!("observation/42/provider-key/00000000000000000007-{digest}.statement");
        assert_eq!(check_name(&terms(), &name), Ok(()));
        let none = Terms {
            streams: 0,
            ..terms()
        };
        assert_eq!(check_name(&none, &name), Err(WriteError::Name));
        for bad in [
            format!("observation/43/provider-key/00000000000000000007-{digest}.statement"),
            format!("observation/42/provider-key/7-{digest}.statement"),
            format!(
                "observation/42/provider-key/00000000000000000007-{}.statement",
                "AB".repeat(32)
            ),
            "observation/42/provider-key/statement-v1.bin".to_string(),
            format!("observation/42/provider-key/x/00000000000000000007-{digest}.statement"),
            // As long as a good name, with a letter of two bytes where it is cut.
            format!(
                "observation/42/provider-key/0000000000000000000é{}.statement",
                "a".repeat(64)
            ),
            format!(
                "observation/42/provider-key/00000000000000000007é{}.statement",
                "a".repeat(63)
            ),
        ] {
            assert_eq!(check_name(&terms(), &bad), Err(WriteError::Name), "{bad}");
        }
        assert_eq!(check_size(&name, MAX_STATEMENT_BYTES), Ok(()));
        assert_eq!(
            check_size(&name, MAX_STATEMENT_BYTES + 1),
            Err(WriteError::StatementSize)
        );
        let batch = format!("observation/42/stdout/{}/{:020}.sealed", "01".repeat(16), 7);
        assert_eq!(check_size(&batch, MAX_STATEMENT_BYTES + 1), Ok(()));
    }

    #[test]
    fn only_the_writer_s_own_names_are_covered() {
        let segment = "01".repeat(16);
        let n = "00000000000000000007";
        for leaf in [
            format!("{n}.sealed"),
            format!("head-{n}-{n}.head"),
            format!("head-{n}-none.head"),
        ] {
            let name = format!("observation/42/stdout/{segment}/{leaf}");
            assert_eq!(check_name(&terms(), &name), Ok(()), "{name}");
        }
        for name in [
            format!("observation/43/stdout/{segment}/{n}.sealed"),
            format!("observation/042/stdout/{segment}/{n}.sealed"),
            format!("observation/42/stderr/{segment}/{n}.sealed"),
            format!("observation/42/stdout/{segment}/7.sealed"),
            format!("observation/42/stdout/{segment}/{n}.sealed/x"),
            format!("observation/42/stdout/../{n}.sealed"),
            format!("observation/42/stdout/{n}.sealed"),
            format!("observation/42/stdout/{segment}/head-{n}.head"),
            format!("observation/42/stdout/{segment}/ {n}.sealed"),
        ] {
            assert_eq!(check_name(&terms(), &name), Err(WriteError::Name), "{name}");
        }
    }
}
