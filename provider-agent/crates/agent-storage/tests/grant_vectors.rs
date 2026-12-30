//! The shared vectors of the read grant (ADR-068 Amendment 1), which the Go
//! tenant library makes (`control-plane/pkg/tenantobjects/grant_test.go`): the
//! node must give each case the verdict it names, and this crate's signer
//! side, `composite`, must derive the same key from the same seed.

use std::collections::HashMap;

use agent_core::composite::{CompositeKeyPair, ParamSet};
use agent_storage::grant::{self, GrantError};
use agent_storage::storagev1::ReadGrant;
use prost::Message;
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

fn expected(verdict: &str) -> Option<GrantError> {
    Some(match verdict {
        "ok" => return None,
        "malformed" => GrantError::Malformed,
        "other_reader" => GrantError::OtherReader,
        "unknown_key" => GrantError::UnknownKey,
        "bad_signature" => GrantError::BadSignature,
        "expired" => GrantError::Expired,
        "too_long" => GrantError::TooLong,
        "not_granted" => GrantError::NotGranted,
        other => panic!("unknown verdict `{other}`"),
    })
}

#[test]
fn the_node_agrees_with_the_tenant_library() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../sdk/vectors/storage-read-grant.json"
    ))
    .unwrap();
    assert_eq!(text(&vectors, "context"), grant::CONTEXT);

    let key =
        CompositeKeyPair::from_seed(ParamSet::Composite65, &bytes(&vectors, "composite_seed"))
            .unwrap();
    assert_eq!(key.public_key(), bytes(&vectors, "public_key"));
    assert_eq!(key.short_id(), hash(&vectors, "grant_key_id"));

    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let name = text(case, "name");
        let encoded = match case["grant"].as_str() {
            Some(changed) => hex::decode(changed).unwrap(),
            None => bytes(&vectors, "grant"),
        };
        let presented = ReadGrant::decode(encoded.as_slice()).unwrap();
        let mut listed = HashMap::new();
        if !text(case, "listed_grant_key_id").is_empty() {
            listed.insert(
                hash(&vectors, "tenant_key"),
                hash(case, "listed_grant_key_id"),
            );
        }
        // The signer of the vectors is the listed account.
        let verdict = grant::check(
            &presented,
            &hash(case, "reader_key"),
            &hash(case, "blob_id"),
            &listed,
            case["now_unix"].as_u64().unwrap(),
        )
        .and_then(|signed| {
            signed
                .of(&hash(&vectors, "tenant_key"))
                .ok_or(GrantError::UnknownKey)
        });
        match expected(text(case, "expect")) {
            None => {
                let granted = verdict.unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(granted.tenant, hash(&vectors, "tenant_key"), "{name}");
                assert_eq!(
                    Some(granted.not_after),
                    vectors["not_after_unix"].as_u64(),
                    "{name}"
                );
            }
            Some(error) => assert_eq!(verdict, Err(error), "{name}"),
        }
    }
}
