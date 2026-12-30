//! The shared vectors of the write grant (ADR-068 Amendment 2), which the Go
//! writer is held to as well: the node must give each case the verdict it
//! names, and read the terms of the accepted one.

use std::collections::HashMap;

use agent_core::composite::{CompositeKeyPair, ParamSet};
use agent_storage::storagev1::WriteGrant;
use agent_storage::write::{self, WriteError};
use serde_json::Value;

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("no `{field}`"))
}

fn bytes(value: &Value, field: &str) -> Vec<u8> {
    hex::decode(text(value, field)).unwrap()
}

fn hash(value: &Value, field: &str) -> [u8; 32] {
    bytes(value, field).try_into().unwrap()
}

fn number(value: &Value, field: &str) -> u64 {
    value[field]
        .as_u64()
        .unwrap_or_else(|| panic!("no `{field}`"))
}

#[test]
fn the_node_agrees_with_the_shared_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../sdk/vectors/storage-write-grant.json"
    ))
    .unwrap();
    assert_eq!(text(&vectors, "context"), write::CONTEXT);
    let key =
        CompositeKeyPair::from_seed(ParamSet::Composite65, &bytes(&vectors, "composite_seed"))
            .unwrap();
    assert_eq!(key.public_key(), bytes(&vectors, "public_key"));
    assert_eq!(key.short_id(), hash(&vectors, "grant_key_id"));
    let tenant: [u8; 32] = key.public_key()[..32].try_into().unwrap();
    let terms = &vectors["terms"];

    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    let mut accepted = None;
    for case in cases {
        let name = text(case, "name");
        let grant = WriteGrant {
            body: bytes(case, "body"),
            public_key: key.public_key(),
            signature: bytes(case, "signature"),
        };
        let mut listed = HashMap::new();
        if !text(case, "listed_grant_key_id").is_empty() {
            listed.insert(tenant, hash(case, "listed_grant_key_id"));
        }
        // The node reads who `writer` acts for on the chain: here it is the
        // writer's own account.
        let writer = hash(case, "writer");
        // The lease of the vectors is the signer's own.
        let verdict = write::check(&grant, &hash(case, "node"), &listed)
            .and_then(|presented| presented.terms_of(&tenant).ok_or(WriteError::UnknownKey))
            .and_then(|accepted| {
                if accepted.agent == writer {
                    Ok(accepted)
                } else {
                    Err(WriteError::OtherWriter)
                }
            });
        let expected = match text(case, "expect") {
            "ok" => {
                accepted = Some(verdict.unwrap_or_else(|error| panic!("{name}: {error}")));
                continue;
            }
            "malformed" => WriteError::Malformed,
            "other_writer" => WriteError::OtherWriter,
            "other_node" => WriteError::OtherNode,
            "unknown_key" => WriteError::UnknownKey,
            "bad_signature" => WriteError::BadSignature,
            other => panic!("unknown verdict `{other}`"),
        };
        assert_eq!(verdict, Err(expected), "{name}");
    }

    let accepted = accepted.expect("an accepted case");
    assert_eq!(accepted.tenant, tenant);
    assert_eq!(accepted.genesis, hash(terms, "genesis"));
    assert_eq!(accepted.lease, number(terms, "lease"));
    assert_eq!(accepted.agent, hash(terms, "agent"));
    assert_eq!(u64::from(accepted.streams), number(terms, "streams"));
    assert_eq!(accepted.max_day_bytes, number(terms, "max_day_bytes"));
    assert_eq!(accepted.max_total_bytes, number(terms, "max_total_bytes"));
    assert_eq!(accepted.expiry_height, number(terms, "expiry_height"));
    for case in vectors["names"].as_array().unwrap() {
        let name = text(case, "name");
        let covered = case["covered"].as_bool().unwrap();
        assert_eq!(
            write::check_name(&accepted, name).is_ok(),
            covered,
            "{name}"
        );
    }
}

/// The Agent's decoder and the node's check read the same bytes: a case whose body is malformed is
/// refused by both, every other body decodes to the vector's terms, and a changed body fails only
/// the signature (SG-decoder: one reading of the signed bytes).
#[test]
fn the_decoder_reads_the_shared_bodies_the_same_way_as_the_node() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../sdk/vectors/storage-write-grant.json"
    ))
    .unwrap();
    let key =
        CompositeKeyPair::from_seed(ParamSet::Composite65, &bytes(&vectors, "composite_seed"))
            .unwrap();
    let terms = &vectors["terms"];
    let mut ok_cases = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let name = text(case, "name");
        let grant = WriteGrant {
            body: bytes(case, "body"),
            public_key: key.public_key(),
            signature: bytes(case, "signature"),
        };
        match text(case, "expect") {
            "malformed" => {
                assert!(
                    write::decode_body(&grant.body).is_err(),
                    "{name}: a malformed body decodes"
                );
            }
            "bad_signature" => {
                // The body was changed after signing: it still decodes, and only the signature fails.
                write::decode_body(&grant.body).unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(
                    write::verify_grant(&grant).unwrap_err(),
                    WriteError::BadSignature,
                    "{name}"
                );
            }
            _ => {
                let verified =
                    write::verify_grant(&grant).unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(verified.tenant, key.public_key()[..32]);
                assert_eq!(verified.body.genesis, hash(terms, "genesis"));
                assert_eq!(verified.body.lease, number(terms, "lease"));
                assert_eq!(verified.body.agent, hash(terms, "agent"));
                assert_eq!(verified.body.streams, number(terms, "streams") as u8);
                assert_eq!(verified.body.max_day_bytes, number(terms, "max_day_bytes"));
                assert_eq!(
                    verified.body.max_total_bytes,
                    number(terms, "max_total_bytes")
                );
                assert_eq!(verified.body.expiry_height, number(terms, "expiry_height"));
                assert_eq!(
                    verified.body.nodes.len(),
                    terms["nodes"].as_array().unwrap().len()
                );
                ok_cases += 1;
            }
        }
    }
    assert!(ok_cases >= 1, "the decoder checked no body that verifies");
}
