//! The network's published mailbox list (ADR-013 Amendment 2), read from the
//! `endpointMailboxes` property of the Agent's own chain spec file.
//!
//! The genesis hash does not cover a spec's properties, so the list is never asked
//! of a node. The validator's reader is
//! control-plane/internal/networkvalidator/mailboxlist.go; both run the cases in its
//! testdata/network-mailboxes.json.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use agent_core::endpoint_publisher::{parse_mailbox_url, MailboxUrl};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_MAILBOXES: usize = 8;
const MAX_URL_BYTES: usize = 255;
const MAX_OPERATOR_BYTES: usize = 64;

/// One entry: the mailbox and the only authority its certificate may come from.
pub struct NetworkMailbox {
    pub url: MailboxUrl,
    pub ca_pem: String,
}

pub struct NetworkMailboxes {
    pub entries: Vec<NetworkMailbox>,
    /// The same on the Agent and on the validator for the same list, so operators
    /// can compare the value both print at start.
    pub hash: String,
}

/// Checks the value of the property. One bad entry refuses the whole list.
pub fn parse(list: &Value) -> Result<NetworkMailboxes> {
    let values = list
        .as_array()
        .context("the published mailbox list is not an array")?;
    ensure!(
        (1..=MAX_MAILBOXES).contains(&values.len()),
        "the published mailbox list has {} entries, not 1 to {MAX_MAILBOXES}",
        values.len()
    );
    let mut hash = Sha256::new();
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for (index, value) in values.iter().enumerate() {
        let entry = parse_entry(value, &mut hash)
            .with_context(|| format!("published mailbox list, entry {}", index + 1))?;
        ensure!(
            seen.insert(identity(&entry.url)),
            "published mailbox list, entry {}: this mailbox is listed twice",
            index + 1
        );
        entries.push(entry);
    }
    Ok(NetworkMailboxes {
        entries,
        hash: hex(&hash.finalize()),
    })
}

/// Names a mailbox whatever its configuration's spelling.
pub fn identity(url: &MailboxUrl) -> (String, u16, String) {
    (
        url.host.to_ascii_lowercase(),
        url.port,
        url.path_prefix.clone(),
    )
}

fn parse_entry(value: &Value, hash: &mut Sha256) -> Result<NetworkMailbox> {
    let fields = value.as_object().context("an entry must be an object")?;
    let field = |name: &str| {
        fields
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("{name:?} must be a string"))
    };
    let (url, ca, operator) = (field("url")?, field("ca")?, field("operator")?);
    ensure!(
        fields.len() == 3,
        "an entry has exactly the fields url, ca and operator"
    );
    ensure!(
        is_operator(operator),
        "operator must be 1 to 64 letters, digits, spaces, dots, dashes or underscores"
    );
    check_url(url)?;
    let parsed = parse_mailbox_url(url, false).map_err(|error| anyhow!("{error}"))?;
    let key = authority_key(ca)?;
    hash.update(format!("{url}\n{}\n{operator}\n", hex(&key)));
    Ok(NetworkMailbox {
        url: parsed,
        ca_pem: ca.to_string(),
    })
}

fn is_operator(text: &str) -> bool {
    let bytes = text.as_bytes();
    (1..=MAX_OPERATOR_BYTES).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(b))
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'.')
}

/// Accepts one spelling of `https://host[:port][/prefix]`, so both sides read the
/// same host and nothing needs normalising. No error quotes the URL.
fn check_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .filter(|_| url.len() <= MAX_URL_BYTES)
        .context("url must start with https:// and hold at most 255 characters")?;
    let (authority, path) = match rest.find('/') {
        Some(slash) => rest.split_at(slash),
        None => (rest, ""),
    };
    ensure!(
        path.split('/').skip(1).all(is_path_segment),
        "the path in url must be plain segments, with no slash at the end"
    );
    let port = if let Some(inner) = authority.strip_prefix('[') {
        let (address, port) = inner
            .split_once(']')
            .context("the IPv6 address in url has no closing bracket")?;
        ensure!(
            address
                .parse::<Ipv6Addr>()
                .is_ok_and(|parsed| parsed.to_string() == address),
            "the IPv6 address in url is not in its canonical form"
        );
        port
    } else {
        let (host, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        check_host(host)?;
        port
    };
    if !port.is_empty() {
        ensure!(
            port.strip_prefix(':').is_some_and(|digits| {
                digits.bytes().all(|b| b.is_ascii_digit())
                    && !digits.starts_with('0')
                    && digits.parse::<u16>().is_ok()
            }),
            "the port in url is not a number from 1 to 65535"
        );
    }
    Ok(())
}

fn is_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with('.')
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn check_host(host: &str) -> Result<()> {
    let is_label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    ensure!(
        host.split('.').all(is_label),
        "the host in url must be a lower-case name or an IP address"
    );
    let last = host.rsplit('.').next().unwrap_or_default();
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    if numeric && host.parse::<Ipv4Addr>().is_err() {
        bail!("the host in url is not a dotted IPv4 address");
    }
    Ok(())
}

/// The SHA-256 of the public key of an entry's one certificate: an Ed25519
/// authority (ADR-048), and nothing else in the string.
fn authority_key(text: &str) -> Result<[u8; 32]> {
    const ONE: &str = "ca must be exactly one PEM certificate";
    ensure!(
        text.starts_with("-----BEGIN CERTIFICATE-----\n")
            && text.matches("-----BEGIN").count() == 1
            && text.trim_end().ends_with("-----END CERTIFICATE-----"),
        ONE
    );
    let chain = crate::mtls::load_cert_chain(text.as_bytes()).context(ONE)?;
    let [der] = chain.as_slice() else { bail!(ONE) };
    let (_, certificate) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|_| anyhow!("ca does not parse as a certificate"))?;
    let key = &certificate.tbs_certificate.subject_pki;
    ensure!(
        key.algorithm.algorithm == x509_parser::oid_registry::OID_SIG_ED25519
            && certificate.is_ca(),
        "ca must be a certificate authority with an Ed25519 key"
    );
    Ok(Sha256::digest(key.raw).into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_published_list_is_read_as_the_shared_cases_say() {
        let cases: Value = serde_json::from_str(include_str!(
            "../../../../control-plane/internal/networkvalidator/testdata/network-mailboxes.json"
        ))
        .unwrap();
        let of = |kind: &str| cases[kind].as_array().unwrap().clone();
        assert!(!of("accepted").is_empty() && !of("refused").is_empty());
        for case in of("accepted") {
            let list = parse(&case["list"]).unwrap_or_else(|e| panic!("{}: {e:#}", case["name"]));
            assert_eq!(
                list.hash,
                case["hash"].as_str().unwrap(),
                "{}",
                case["name"]
            );
            assert_eq!(list.entries.len(), case["list"].as_array().unwrap().len());
        }
        for case in of("refused") {
            assert!(parse(&case["list"]).is_err(), "{} accepted", case["name"]);
        }
    }
}
