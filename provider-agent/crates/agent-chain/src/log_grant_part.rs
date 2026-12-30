//! The log-grant part's plaintext (ADR-068 Amendment 2): the tenant's write grant for one lease's
//! logs, the storage nodes' locators, and when the grant ends. It is sealed with the
//! [`LOG_GRANT`](crate::image_layers_part::LOG_GRANT) kind, and its frame carries the same
//! `not_after` (checked by the caller).
//!
//! Layout, all integers little-endian, no trailing bytes:
//!
//! ```text
//! "OILG" | version (2) | not_after (u64)
//! body_len (u32) | body | public_key_len (u32) | public_key | signature_len (u32) | signature
//! node_count (u8, 1..=3) | per node: account (32) | address_len (u16, 1..=128) | address (UTF-8, no whitespace)
//! recipient_len (u32) | recipient (the tenant's observation public key, sealed to the logs)
//! ```

//! The recipient is inside the sealed part, so the tenant's frame signature covers it, and the frame
//! binds it to the genesis, the lease and the `not_after` (SG37, the recipient key rule): a swapped
//! key or a key from another lease fails the frame check before the part is opened.
//!
//! Every length is checked against its cap before anything is read or allocated, and the grant's
//! nodes must be exactly the accounts the part names (one locator per node, no extras).

use agent_storage::storagev1::WriteGrant;
use agent_storage::write;

use crate::image_layers_part::NodeEntry;

const MAGIC: &[u8; 4] = b"OILG";
const VERSION: u8 = 2;

/// The largest plaintext a log-grant part may be.
pub const MAX_LOG_GRANT_PART_BYTES: usize = 64 * 1024;
/// The largest grant body, public key or signature the part may carry.
pub const MAX_GRANT_FIELD_BYTES: usize = 4096;
/// The storage nodes a grant names (WG1): at most three.
pub const MAX_LOG_GRANT_NODES: usize = 3;
/// The longest storage node address.
pub const MAX_ADDRESS_BYTES: usize = 128;

/// An opened log-grant part.
#[derive(Clone)]
pub struct LogGrantPart {
    pub not_after_unix: u64,
    pub grant: WriteGrant,
    pub nodes: Vec<NodeEntry>,
    /// The tenant's observation public key, as bytes: the logs are sealed to it. Checked by the
    /// session when it starts (a bad key switches that lease's logs off with a reason).
    pub recipient: Vec<u8>,
}

impl std::fmt::Debug for LogGrantPart {
    /// Prints the lease's end and the node count, never the grant's bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogGrantPart")
            .field("not_after_unix", &self.not_after_unix)
            .field("nodes", &self.nodes.len())
            .field("recipient_bytes", &self.recipient.len())
            .finish()
    }
}

/// Why a log-grant part is refused. The reason names the rule, never a byte of the part.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LogGrantPartError {
    #[error("the log-grant part is larger than {MAX_LOG_GRANT_PART_BYTES} bytes")]
    TooLarge,
    #[error("the log-grant part is not a log-grant part of a known version")]
    Format,
    #[error("the log-grant part is cut short or has bytes after its end")]
    Length,
    #[error("a grant field is larger than {MAX_GRANT_FIELD_BYTES} bytes or empty")]
    GrantField,
    #[error("the log-grant part names no storage node, or more than {MAX_LOG_GRANT_NODES}")]
    Nodes,
    #[error("the log-grant part names a storage node twice")]
    DuplicateNode,
    #[error("a storage node address is empty, too long, or has whitespace")]
    Address,
    #[error("the log-grant part's storage nodes are not the grant's nodes")]
    NodesMismatch,
    #[error("the grant body does not decode")]
    Body,
}

/// A reader over the plaintext that refuses every read past the end, before it is made.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LogGrantPartError> {
        if self.0.len() < n {
            return Err(LogGrantPartError::Length);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, LogGrantPartError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, LogGrantPartError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, LogGrantPartError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, LogGrantPartError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    /// A length-prefixed grant field, capped before it is read.
    fn field(&mut self) -> Result<Vec<u8>, LogGrantPartError> {
        let len = self.u32()? as usize;
        if len == 0 || len > MAX_GRANT_FIELD_BYTES {
            return Err(LogGrantPartError::GrantField);
        }
        Ok(self.take(len)?.to_vec())
    }
}

/// Encodes a part in the layout above. The Agent never writes a part; the tenant's tool does.
pub fn encode(part: &LogGrantPart) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&part.not_after_unix.to_le_bytes());
    for field in [
        &part.grant.body,
        &part.grant.public_key,
        &part.grant.signature,
    ] {
        out.extend_from_slice(&(field.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
    }
    out.push(part.nodes.len() as u8);
    for node in &part.nodes {
        out.extend_from_slice(&node.account);
        out.extend_from_slice(&(node.address.len() as u16).to_le_bytes());
        out.extend_from_slice(node.address.as_bytes());
    }
    out.extend_from_slice(&(part.recipient.len() as u32).to_le_bytes());
    out.extend_from_slice(&part.recipient);
    out
}

/// Parses the opened plaintext of a log-grant part. The grant's body must decode, and the part's
/// nodes must be exactly the accounts the grant names. The grant's signature is checked by the
/// caller (`write::verify_grant`), and so is the frame's `not_after`.
pub fn parse(plain: &[u8]) -> Result<LogGrantPart, LogGrantPartError> {
    if plain.len() > MAX_LOG_GRANT_PART_BYTES {
        return Err(LogGrantPartError::TooLarge);
    }
    let mut reader = Reader(plain);
    if reader.take(4)? != MAGIC || reader.u8()? != VERSION {
        return Err(LogGrantPartError::Format);
    }
    let not_after_unix = reader.u64()?;
    let grant = WriteGrant {
        body: reader.field()?,
        public_key: reader.field()?,
        signature: reader.field()?,
    };
    let count = usize::from(reader.u8()?);
    if count == 0 || count > MAX_LOG_GRANT_NODES {
        return Err(LogGrantPartError::Nodes);
    }
    let mut nodes: Vec<NodeEntry> = Vec::with_capacity(count);
    for _ in 0..count {
        let account: [u8; 32] = reader.take(32)?.try_into().unwrap();
        if nodes.iter().any(|n| n.account == account) {
            return Err(LogGrantPartError::DuplicateNode);
        }
        let len = usize::from(reader.u16()?);
        if len == 0 || len > MAX_ADDRESS_BYTES {
            return Err(LogGrantPartError::Address);
        }
        let address =
            std::str::from_utf8(reader.take(len)?).map_err(|_| LogGrantPartError::Address)?;
        if address.contains(char::is_whitespace) {
            return Err(LogGrantPartError::Address);
        }
        nodes.push(NodeEntry {
            account,
            address: address.to_string(),
        });
    }
    let recipient = reader.field()?;
    if !reader.0.is_empty() {
        return Err(LogGrantPartError::Length);
    }
    let body = write::decode_body(&grant.body).map_err(|_| LogGrantPartError::Body)?;
    let mut named: Vec<[u8; 32]> = body.nodes.clone();
    let mut located: Vec<[u8; 32]> = nodes.iter().map(|n| n.account).collect();
    named.sort_unstable();
    located.sort_unstable();
    if named != located {
        return Err(LogGrantPartError::NodesMismatch);
    }
    Ok(LogGrantPart {
        not_after_unix,
        grant,
        nodes,
        recipient,
    })
}

/// Why a log-grant part is not for this lease, this Agent and this tenant (SG37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LogGrantCheckError {
    #[error("the grant does not verify under its own tenant key")]
    Grant,
    #[error("the grant's tenant is not the lease's consumer")]
    Tenant,
    #[error("the grant names another genesis")]
    Genesis,
    #[error("the grant names another lease")]
    Lease,
    #[error("the grant names another Agent")]
    Agent,
}

/// Checks a parsed part against the lease it was fetched for, before any writer starts (SG37): the
/// grant verifies under its tenant key, that tenant is the lease's consumer, and the grant names
/// this genesis, this lease and this Agent. The part is returned only when all of it holds.
pub fn check_for(
    part: &LogGrantPart,
    genesis: [u8; 32],
    lease: u64,
    consumer: [u8; 32],
    agent: [u8; 32],
) -> Result<write::Verified, LogGrantCheckError> {
    let verified = write::verify_grant(&part.grant).map_err(|_| LogGrantCheckError::Grant)?;
    if verified.tenant != consumer {
        return Err(LogGrantCheckError::Tenant);
    }
    if verified.body.genesis != genesis {
        return Err(LogGrantCheckError::Genesis);
    }
    if verified.body.lease != lease {
        return Err(LogGrantCheckError::Lease);
    }
    if verified.body.agent != agent {
        return Err(LogGrantCheckError::Agent);
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The part or the refusal's text: `unwrap` would need `Debug` on the part.
    fn must<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("{error}"),
        }
    }

    /// The part tenantctl builds (sdk/vectors/log-grant-part.json, checked on its side too): this Agent opens
    /// it with the provider's key, parses it, and accepts its grant for the lease.
    #[test]
    fn the_part_tenantctl_sends_opens_and_parses() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../../sdk/vectors/log-grant-part.json"))
                .unwrap();
        let bytes = |name: &str| hex::decode(v[name].as_str().unwrap()).unwrap();
        let genesis: [u8; 32] = bytes("genesis").try_into().unwrap();
        let lease = v["lease"].as_u64().unwrap();
        let provider = must(crate::hybridkem::PrivateKey::from_seed(&bytes(
            "provider_seed",
        )));
        let plain = must(crate::image_layers_part::open_plain(
            crate::image_layers_part::LOG_GRANT,
            &provider,
            &genesis,
            lease,
            &bytes("sealed"),
        ));
        assert_eq!(*plain, bytes("plain"));
        let part = must(parse(&plain));
        assert_eq!(part.not_after_unix, v["not_after"].as_u64().unwrap());
        assert_eq!(part.nodes.len(), 3);
        assert!(part
            .nodes
            .iter()
            .all(|n| n.address == v["address"].as_str().unwrap()));
        let observation = must(crate::hybridkem::PrivateKey::from_seed(&bytes(
            "observation_seed",
        )));
        assert_eq!(part.recipient, observation.public_key().to_bytes());
        let tenant: [u8; 32] = part.grant.public_key[..32].try_into().unwrap();
        must(check_for(&part, genesis, lease, tenant, [0xa1; 32]));
    }

    /// The grant of the shared vector's accepted case, so the part carries a real, signed grant.
    fn shared_grant() -> (WriteGrant, Vec<[u8; 32]>) {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../sdk/vectors/storage-write-grant.json"
        ))
        .unwrap();
        let case = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["expect"] == "ok")
            .unwrap()
            .clone();
        let hex_field = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
        let grant = WriteGrant {
            body: hex_field(&case["body"]),
            public_key: hex_field(&vectors["public_key"]),
            signature: hex_field(&case["signature"]),
        };
        let nodes = vectors["terms"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| {
                hex::decode(n.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect();
        (grant, nodes)
    }

    fn part() -> LogGrantPart {
        let (grant, nodes) = shared_grant();
        LogGrantPart {
            not_after_unix: 1_900_000_000,
            recipient: crate::hybridkem::PrivateKey::from_seed(&[0x11; 32])
                .unwrap()
                .public_key()
                .to_bytes(),
            grant,
            nodes: nodes
                .into_iter()
                .enumerate()
                .map(|(i, account)| NodeEntry {
                    account,
                    address: format!("10.0.0.{}:50181", i + 1),
                })
                .collect(),
        }
    }

    #[test]
    fn a_part_round_trips_and_its_nodes_are_the_grants() {
        let original = part();
        let parsed = must(parse(&encode(&original)));
        assert_eq!(parsed.not_after_unix, original.not_after_unix);
        assert_eq!(parsed.grant.body, original.grant.body);
        assert_eq!(parsed.nodes.len(), 3);
    }

    #[test]
    fn a_part_that_does_not_match_its_refusals_is_refused_by_name() {
        let good = encode(&part());
        // Bad magic and bad version.
        let mut bad = good.clone();
        bad[0] ^= 1;
        assert_eq!(parse(&bad).unwrap_err(), LogGrantPartError::Format);
        let mut bad = good.clone();
        bad[4] = 3;
        assert_eq!(parse(&bad).unwrap_err(), LogGrantPartError::Format);
        // A byte after the last node.
        let mut bad = good.clone();
        bad.push(0);
        assert_eq!(parse(&bad).unwrap_err(), LogGrantPartError::Length);
        // Cut short.
        assert_eq!(
            parse(&good[..good.len() - 1]).unwrap_err(),
            LogGrantPartError::Length
        );
        // Too large, refused before anything is read.
        let big = vec![0u8; MAX_LOG_GRANT_PART_BYTES + 1];
        assert_eq!(parse(&big).unwrap_err(), LogGrantPartError::TooLarge);
    }

    #[test]
    fn a_node_outside_the_grant_or_a_duplicate_is_refused() {
        let mut outside = part();
        outside.nodes[0].account = [0xee; 32];
        assert_eq!(
            parse(&encode(&outside)).unwrap_err(),
            LogGrantPartError::NodesMismatch
        );
        let mut twice = part();
        twice.nodes[1].account = twice.nodes[0].account;
        assert_eq!(
            parse(&encode(&twice)).unwrap_err(),
            LogGrantPartError::DuplicateNode
        );
        let mut empty = part();
        empty.nodes.clear();
        assert_eq!(
            parse(&encode(&empty)).unwrap_err(),
            LogGrantPartError::Nodes
        );
        let mut spaced = part();
        spaced.nodes[0].address = "10.0.0.1 :50181".into();
        assert_eq!(
            parse(&encode(&spaced)).unwrap_err(),
            LogGrantPartError::Address
        );
    }

    #[test]
    fn a_grant_field_over_its_cap_is_refused_before_it_is_read() {
        let mut huge = part();
        huge.grant.body = vec![0u8; MAX_GRANT_FIELD_BYTES + 1];
        assert_eq!(
            parse(&encode(&huge)).unwrap_err(),
            LogGrantPartError::GrantField
        );
    }

    #[test]
    fn the_grant_signature_still_verifies_after_the_part_is_opened() {
        let parsed = must(parse(&encode(&part())));
        assert!(write::verify_grant(&parsed.grant).is_ok());
    }

    #[test]
    fn a_part_is_checked_against_its_lease_its_tenant_and_its_agent() {
        let part = part();
        let body = write::verify_grant(&part.grant).unwrap().body;
        let tenant = write::verify_grant(&part.grant).unwrap().tenant;
        let ok = check_for(&part, body.genesis, body.lease, tenant, body.agent);
        assert!(ok.is_ok());
        let mut other_tenant = tenant;
        other_tenant[0] ^= 1;
        assert_eq!(
            check_for(&part, body.genesis, body.lease, other_tenant, body.agent).unwrap_err(),
            LogGrantCheckError::Tenant
        );
        assert_eq!(
            check_for(&part, [8; 32], body.lease, tenant, body.agent).unwrap_err(),
            LogGrantCheckError::Genesis
        );
        assert_eq!(
            check_for(&part, body.genesis, body.lease + 1, tenant, body.agent).unwrap_err(),
            LogGrantCheckError::Lease
        );
        assert_eq!(
            check_for(&part, body.genesis, body.lease, tenant, [9; 32]).unwrap_err(),
            LogGrantCheckError::Agent
        );
    }

    /// The shared plaintext vector: the accepted part and its refusals, as the Go writer must produce
    /// and read them. Written with OPENINFRA_REGENERATE_LOG_GRANT_PLAIN=1.
    fn vector_cases() -> serde_json::Value {
        let good = encode(&part());
        let mut cases = vec![serde_json::json!({
            "name": "accepted",
            "plain": hex::encode(&good),
            "expect": "ok",
        })];
        let mut refuse = |name: &str, plain: Vec<u8>, expect: &str| {
            cases.push(serde_json::json!({
                "name": name,
                "plain": hex::encode(plain),
                "expect": expect,
            }));
        };
        let mut bad_magic = good.clone();
        bad_magic[0] ^= 1;
        refuse("a bad magic", bad_magic, "Format");
        let mut bad_version = good.clone();
        bad_version[4] = 3;
        refuse("another version", bad_version, "Format");
        let mut no_recipient = part();
        no_recipient.recipient.clear();
        refuse("no recipient key", encode(&no_recipient), "GrantField");
        let mut big_recipient = part();
        big_recipient.recipient = vec![0x5a; MAX_GRANT_FIELD_BYTES + 1];
        refuse(
            "a recipient over its cap",
            encode(&big_recipient),
            "GrantField",
        );
        let mut trailing = good.clone();
        trailing.push(0);
        refuse("a trailing byte", trailing, "Length");
        refuse("cut short", good[..good.len() - 1].to_vec(), "Length");
        let mut outside = part();
        outside.nodes[0].account = [0xee; 32];
        refuse(
            "a node outside the grant",
            encode(&outside),
            "NodesMismatch",
        );
        let mut twice = part();
        twice.nodes[1].account = twice.nodes[0].account;
        refuse("a node twice", encode(&twice), "DuplicateNode");
        let mut empty = part();
        empty.nodes.clear();
        refuse("no node", encode(&empty), "Nodes");
        let mut spaced = part();
        spaced.nodes[0].address = "10.0.0.1 :50181".into();
        refuse("an address with whitespace", encode(&spaced), "Address");
        serde_json::json!({
            "description": "The log-grant part's plaintext (ADR-068 Amendment 2): accepted and refused cases.",
            "not_after": 1_900_000_000u64,
            "cases": cases,
        })
    }

    #[test]
    fn write_the_shared_log_grant_plaintext_vector() {
        if std::env::var("OPENINFRA_REGENERATE_LOG_GRANT_PLAIN").as_deref() != Ok("1") {
            return;
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/",
            "testdata/log-grant-plaintext.json"
        );
        let mut text = serde_json::to_string_pretty(&vector_cases()).unwrap();
        text.push('\n');
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn the_shared_log_grant_plaintext_vector_is_checked() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/log-grant-plaintext.json"
        ))
        .expect("the shared plaintext vector is committed");
        let committed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            committed,
            vector_cases(),
            "the committed vector is stale: regenerate it"
        );
        for case in committed["cases"].as_array().unwrap() {
            let plain = hex::decode(case["plain"].as_str().unwrap()).unwrap();
            let expect = case["expect"].as_str().unwrap();
            let got = parse(&plain);
            if expect == "ok" {
                let part = must(got);
                assert_eq!(
                    part.not_after_unix,
                    committed["not_after"].as_u64().unwrap()
                );
                assert!(write::verify_grant(&part.grant).is_ok());
            } else {
                let error = got
                    .err()
                    .unwrap_or_else(|| panic!("{} was accepted", case["name"]));
                assert_eq!(
                    format!("{error:?}").split('(').next().unwrap(),
                    expect,
                    "{}",
                    case["name"]
                );
            }
        }
    }
}
