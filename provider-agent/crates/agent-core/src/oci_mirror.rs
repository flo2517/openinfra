//! ADR-077 slice L0: the routing of the Agent's loopback OCI mirror.
//!
//! This is the request logic only, with no socket. The mirror answers the
//! distribution API for digests named in an accepted lease, and only for
//! content it can verify. Docker pulls `127.0.0.1:<port>/<repo>@sha256:<m>`
//! through it. The Stage 0 digest check (ADR-052 §3) stays in force.
//!
//! Rules (ADR-077 §3):
//! - Only digests in the `allowed` set are served. Everything else is 404.
//! - Tag references are refused: only `sha256:<64 hex>` is served.
//! - Served bytes are re-hashed before they leave. A mismatch is 404, never
//!   a wrong blob.
//! - HEAD returns the status and headers without a body.

use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Where the verified layer bytes come from. The L1 layer store implements it.
pub trait MirrorStore {
    /// The bytes stored under `digest`, if any. The caller verifies them.
    fn content(&self, digest: &str) -> Option<Vec<u8>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl MirrorResponse {
    fn new(status: u16, body: Vec<u8>) -> Self {
        Self { status, body }
    }
}

/// Answers one request. `method` is the HTTP method, `path` the request path
/// without a query string. The result has no body for HEAD.
pub fn route(
    method: &str,
    path: &str,
    allowed: &HashSet<String>,
    store: &dyn MirrorStore,
) -> MirrorResponse {
    let head = method == "HEAD";
    if method != "GET" && !head {
        return MirrorResponse::new(405, Vec::new());
    }
    if path == "/v2/" || path == "/v2" {
        return MirrorResponse::new(200, Vec::new());
    }
    let Some(digest) = served_digest(path) else {
        return MirrorResponse::new(404, Vec::new());
    };
    if !allowed.contains(digest) {
        return MirrorResponse::new(404, Vec::new());
    }
    let Some(bytes) = store.content(digest) else {
        return MirrorResponse::new(404, Vec::new());
    };
    if sha256_digest(&bytes) != digest {
        return MirrorResponse::new(404, Vec::new());
    }
    MirrorResponse::new(200, if head { Vec::new() } else { bytes })
}

/// The digest a `/v2/<name>/manifests/<ref>` or `/v2/<name>/blobs/<digest>`
/// path names, when the reference is a `sha256:<64 lowercase hex>` digest.
fn served_digest(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/v2/")?;
    let (name, reference) = rest
        .rsplit_once("/manifests/")
        .or_else(|| rest.rsplit_once("/blobs/"))?;
    if name.is_empty() || name.contains("..") {
        return None;
    }
    let hex_part = reference.strip_prefix("sha256:")?;
    let well_formed = hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    well_formed.then_some(reference)
}

/// `sha256:<hex>` of `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct FakeStore(HashMap<String, Vec<u8>>);

    impl MirrorStore for FakeStore {
        fn content(&self, digest: &str) -> Option<Vec<u8>> {
            self.0.get(digest).cloned()
        }
    }

    fn layer() -> (String, Vec<u8>) {
        let bytes = b"layer bytes".to_vec();
        (sha256_digest(&bytes), bytes)
    }

    #[test]
    fn serves_an_allowed_verified_blob_and_manifest_by_digest() {
        let (digest, bytes) = layer();
        let store = FakeStore(HashMap::from([(digest.clone(), bytes.clone())]));
        let allowed = HashSet::from([digest.clone()]);
        let blob = route(
            "GET",
            &format!("/v2/tenant/app/blobs/{digest}"),
            &allowed,
            &store,
        );
        assert_eq!(
            blob,
            MirrorResponse {
                status: 200,
                body: bytes.clone()
            }
        );
        let manifest = route(
            "GET",
            &format!("/v2/tenant/app/manifests/{digest}"),
            &allowed,
            &store,
        );
        assert_eq!(manifest.status, 200);
    }

    #[test]
    fn refuses_a_digest_no_accepted_lease_names() {
        let (digest, bytes) = layer();
        let store = FakeStore(HashMap::from([(digest.clone(), bytes)]));
        let response = route(
            "GET",
            &format!("/v2/t/a/blobs/{digest}"),
            &HashSet::new(),
            &store,
        );
        assert_eq!(response.status, 404);
    }

    #[test]
    fn refuses_a_tag_reference() {
        let (digest, bytes) = layer();
        let store = FakeStore(HashMap::from([(digest.clone(), bytes)]));
        let allowed = HashSet::from([digest]);
        assert_eq!(
            route("GET", "/v2/t/a/manifests/latest", &allowed, &store).status,
            404
        );
        assert_eq!(
            route("GET", "/v2/t/a/manifests/1.36", &allowed, &store).status,
            404
        );
    }

    #[test]
    fn never_serves_bytes_that_do_not_hash_to_the_digest() {
        let (digest, _) = layer();
        let store = FakeStore(HashMap::from([(digest.clone(), b"tampered".to_vec())]));
        let allowed = HashSet::from([digest.clone()]);
        let response = route("GET", &format!("/v2/t/a/blobs/{digest}"), &allowed, &store);
        assert_eq!(
            response,
            MirrorResponse {
                status: 404,
                body: Vec::new()
            }
        );
    }

    #[test]
    fn head_returns_status_without_a_body() {
        let (digest, bytes) = layer();
        let store = FakeStore(HashMap::from([(digest.clone(), bytes)]));
        let allowed = HashSet::from([digest.clone()]);
        let response = route("HEAD", &format!("/v2/t/a/blobs/{digest}"), &allowed, &store);
        assert_eq!(
            response,
            MirrorResponse {
                status: 200,
                body: Vec::new()
            }
        );
    }

    #[test]
    fn base_endpoint_answers_and_other_methods_are_refused() {
        let store = FakeStore(HashMap::new());
        assert_eq!(route("GET", "/v2/", &HashSet::new(), &store).status, 200);
        assert_eq!(route("POST", "/v2/", &HashSet::new(), &store).status, 405);
        assert_eq!(route("GET", "/other", &HashSet::new(), &store).status, 404);
    }

    #[test]
    fn traversal_in_the_repository_name_is_refused() {
        let (digest, bytes) = layer();
        let store = FakeStore(HashMap::from([(digest.clone(), bytes)]));
        let allowed = HashSet::from([digest.clone()]);
        let response = route("GET", &format!("/v2/../x/blobs/{digest}"), &allowed, &store);
        assert_eq!(response.status, 404);
    }
}
