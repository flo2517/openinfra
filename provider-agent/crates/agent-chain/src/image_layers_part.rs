//! The image-layers part of a lease's delivery (ADR-077, "the layer part").
//!
//! A pull-mode Agent gets its lease's sealed spec from the tenant's mailbox (ADR-045 §4). The
//! image's layers need one more part: the read grant the tenant signed for this lease and this
//! Agent (ADR-068 Amendment 1), and, for each layer digest, where its blob is and how to open it.
//! That part is its own envelope kind, `image-layers`, next to the spec and not inside it, so the
//! committed spec stays as it is (the existing kinds are not touched).
//!
//! The part is HPKE-sealed to the Agent's own key, under its own `info` (the domain below, the
//! chain's genesis and the lease id), so it cannot be opened for another lease or read as a spec.
//! The channel is untrusted: any mismatch fails the open, and a wrong map can only make a read
//! fail, since every byte read is checked against its layer digest.
//!
//! Renewal: the same lease may get a later part with a later `not_after_unix`. The Agent keeps
//! the latest part whose `not_after_unix` has not passed; a part never widens the blobs of the
//! one it replaces beyond what the grant it carries names.

use agent_core::object_seal::ObjectKey;
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

use serde::Deserialize;

use crate::hybridkem::{self, PrivateKey};

/// The HPKE info domain of the layer part (NUL included, as the spec envelope's).
pub const LAYERS_INFO_DOMAIN: &[u8] = b"openinfra-image-layers-part-v1\0";
/// The mailbox path suffix of this envelope kind: `GET {locator}/envelopes/{lease_id}/image-layers`.
pub const LAYERS_PATH_SUFFIX: &str = "image-layers";
/// The largest sealed part the Agent reads (bounds the layer map as well).
pub const MAX_LAYERS_PART_BYTES: usize = 64 * 1024;
/// The most layers one image may have.
pub const MAX_LAYERS: usize = 512;
/// The largest encoded read grant the part may carry.
pub const MAX_GRANT_BYTES: usize = 16 * 1024;
/// The most storage nodes one part may name: ADR-068 places three copies, so eight is ample and
/// bounds how many addresses a tenant can make the Agent dial (RH10).
pub const MAX_NODES: usize = 8;
/// The largest plaintext of one object (ADR-068: 256 MiB).
pub const MAX_OBJECT_SIZE: u64 = 256 << 20;

/// One kind of sealed part (ADR-077 Amendment 1 for image layers, ADR-068 Amendment 2 for log
/// grants): the domain of its frame signature and the domain of its sealing. A signature of one
/// kind never verifies as another, and a part sealed as one kind never opens as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartKind {
    pub signature_domain: &'static [u8],
    pub info_domain: &'static [u8],
}

/// The image-layers kind. Its domains are the ones the functions without a kind use.
pub const IMAGE_LAYERS: PartKind = PartKind {
    signature_domain: SIGNATURE_DOMAIN,
    info_domain: LAYERS_INFO_DOMAIN,
};

/// The mailbox path suffix of the log-grant route: `GET {locator}/envelopes/{lease_id}/log-grant`.
pub const LOG_GRANT_PATH_SUFFIX: &str = "log-grant";

/// The log-grant kind: the tenant's write grant for a lease's logs, sealed to the lease's provider
/// (ADR-068 Amendment 2). Its domains are its own, shared with the Go mailbox's `envelopesig.LogGrant`.
pub const LOG_GRANT: PartKind = PartKind {
    signature_domain: b"openinfra-log-grant-part-sig-v1\0",
    info_domain: b"openinfra-log-grant-part-v1\0",
};

/// `info` of a part of `kind` for a lease: the kind's domain, the genesis hash, then the lease id.
pub fn info_for(kind: PartKind, genesis_hash: &[u8; 32], lease_id: u64) -> Vec<u8> {
    let mut info = Vec::with_capacity(kind.info_domain.len() + 32 + 8);
    info.extend_from_slice(kind.info_domain);
    info.extend_from_slice(genesis_hash);
    info.extend_from_slice(&lease_id.to_le_bytes());
    info
}

/// `info` of the layer part for a lease: the domain, the genesis hash, then the lease id.
pub fn layers_info(genesis_hash: &[u8; 32], lease_id: u64) -> Vec<u8> {
    info_for(IMAGE_LAYERS, genesis_hash, lease_id)
}

/// One layer as the part gives it. It holds a data key, so it has no `Debug` and is never logged.
#[derive(Clone)]
pub struct LayerEntry {
    pub digest: String,
    pub blob: [u8; 32],
    pub object_id: [u8; 16],
    pub key: ObjectKey,
    pub size: u64,
}

/// A storage node that holds the image's blobs: the account it is registered under, and where
/// to dial it. The node's key is not in the part: it comes from the finalized provider registry
/// (see `storage_node_key`), so the tenant's part cannot pick a key.
#[derive(Clone)]
pub struct NodeEntry {
    pub account: [u8; 32],
    pub address: String,
}

/// The opened part: the grant (encoded, as the storage node reads it), when it ends, the nodes
/// that hold the blobs, and the layers.
pub struct LayersPart {
    pub grant: Vec<u8>,
    pub not_after_unix: u64,
    pub nodes: Vec<NodeEntry>,
    pub layers: Vec<LayerEntry>,
}

/// Why a part is refused. The reason names the rule, never a key or a byte of the part.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PartError {
    #[error("the layer part does not open for this lease")]
    Open,
    #[error("the layer part is not valid JSON of the expected shape")]
    Shape,
    #[error("the layer part is larger than {MAX_LAYERS_PART_BYTES} bytes")]
    TooLarge,
    #[error("the layer part lists more than {MAX_LAYERS} layers")]
    TooManyLayers,
    #[error("the layer part names a layer twice")]
    Duplicate,
    #[error("the layer part has a field of the wrong size or form")]
    Field,
    #[error("the layer part's grant is too large")]
    Grant,
    #[error("the layer part names no storage node, or more than {MAX_NODES}")]
    Nodes,
    #[error("the layer part names a storage node twice")]
    DuplicateNode,
    #[error("the layer part is not signed by the lease's consumer, or its not_after differs")]
    Signature,
}

#[derive(Deserialize)]
struct Wire {
    grant: String,
    not_after_unix: u64,
    nodes: Vec<WireNode>,
    layers: Vec<WireLayer>,
}

#[derive(Deserialize)]
struct WireNode {
    account: String,
    address: String,
}

#[derive(Deserialize)]
struct WireLayer {
    digest: String,
    blob: String,
    object_id: String,
    key: String,
    size: u64,
}

fn is_layer_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn fixed<const N: usize>(text: &str) -> Result<[u8; N], PartError> {
    let mut bytes = hex::decode(text).map_err(|_| PartError::Field)?;
    let out: Result<[u8; N], _> = bytes.as_slice().try_into();
    bytes.zeroize();
    out.map_err(|_| PartError::Field)
}

/// Parses the opened plaintext of a layer part. Duplicate digests, oversized fields and malformed
/// hex are refused by name.
pub fn parse(plain: &[u8]) -> Result<LayersPart, PartError> {
    if plain.len() > MAX_LAYERS_PART_BYTES {
        return Err(PartError::TooLarge);
    }
    let wire: Wire = serde_json::from_slice(plain).map_err(|_| PartError::Shape)?;
    if wire.layers.len() > MAX_LAYERS {
        return Err(PartError::TooManyLayers);
    }
    let grant = hex::decode(&wire.grant).map_err(|_| PartError::Field)?;
    if grant.is_empty() || grant.len() > MAX_GRANT_BYTES {
        return Err(PartError::Grant);
    }
    if wire.nodes.is_empty() || wire.nodes.len() > MAX_NODES {
        return Err(PartError::Nodes);
    }
    let mut accounts = HashSet::new();
    let mut addresses = HashSet::new();
    let mut nodes = Vec::with_capacity(wire.nodes.len());
    for node in wire.nodes {
        let account: [u8; 32] = fixed(&node.account)?;
        if !accounts.insert(account) {
            return Err(PartError::DuplicateNode);
        }
        // The same address at most once per part (RH10).
        if !addresses.insert(node.address.clone()) {
            return Err(PartError::DuplicateNode);
        }
        if node.address.is_empty()
            || node.address.len() > 128
            || node.address.contains(char::is_whitespace)
        {
            return Err(PartError::Field);
        }
        nodes.push(NodeEntry {
            account,
            address: node.address,
        });
    }
    let mut seen = HashSet::new();
    let mut layers = Vec::with_capacity(wire.layers.len());
    for mut layer in wire.layers {
        if !is_layer_digest(&layer.digest) {
            return Err(PartError::Field);
        }
        if !seen.insert(layer.digest.clone()) {
            return Err(PartError::Duplicate);
        }
        if layer.size == 0 || layer.size > MAX_OBJECT_SIZE {
            return Err(PartError::Field);
        }
        let mut key_text = std::mem::take(&mut layer.key);
        let raw_key: Result<[u8; 32], PartError> = fixed(&key_text);
        key_text.zeroize();
        let mut raw_key = raw_key?;
        let key = ObjectKey::from_bytes(raw_key);
        raw_key.zeroize();
        layers.push(LayerEntry {
            digest: layer.digest,
            blob: fixed(&layer.blob)?,
            object_id: fixed(&layer.object_id)?,
            key,
            size: layer.size,
        });
    }
    Ok(LayersPart {
        grant,
        not_after_unix: wire.not_after_unix,
        nodes,
        layers,
    })
}

/// The domain of the consumer's signature over a layer part (LY1).
pub const SIGNATURE_DOMAIN: &[u8] = b"openinfra-image-layers-part-sig-v1\0";
/// The Sr25519 signing context (the same one the wallet login and the caller check use).
const SR25519_CONTEXT: &[u8] = b"substrate";
/// The outer frame's clear header (LY5): the scheme byte (0 = Ed25519, 1 = Sr25519), the
/// 64-byte signature, then `not_after` (u64 LE, in clear, so the mailbox can apply its
/// replacement rule without opening the part).
pub const OUTER_HEADER_BYTES: usize = 1 + 64 + 8;
const SCHEME_ED25519: u8 = 0;
const SCHEME_SR25519: u8 = 1;

/// What the consumer signs: the domain, the genesis, the lease id, `not_after` and the sha256 of
/// the sealed part. The sealed part is bound by its hash, so the signature covers its bytes.
pub fn signed_message(
    genesis_hash: &[u8; 32],
    lease_id: u64,
    not_after_unix: u64,
    sealed: &[u8],
) -> Vec<u8> {
    signed_message_for(IMAGE_LAYERS, genesis_hash, lease_id, not_after_unix, sealed)
}

/// [`signed_message`] for a part of `kind`: the kind's signature domain, then the same fields.
pub fn signed_message_for(
    kind: PartKind,
    genesis_hash: &[u8; 32],
    lease_id: u64,
    not_after_unix: u64,
    sealed: &[u8],
) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut message = kind.signature_domain.to_vec();
    message.extend_from_slice(genesis_hash);
    message.extend_from_slice(&lease_id.to_le_bytes());
    message.extend_from_slice(&not_after_unix.to_le_bytes());
    message.extend_from_slice(&Sha256::digest(sealed));
    message
}

/// Checks an outer frame's consumer signature (LY1, LY5) and returns its `not_after` and the
/// sealed part. Ed25519 and Sr25519 only (ADR-048); any other scheme byte is refused.
pub fn verify_frame(
    genesis_hash: &[u8; 32],
    lease_id: u64,
    consumer: &[u8; 32],
    outer: &[u8],
) -> Result<(u64, Vec<u8>), PartError> {
    verify_frame_for(IMAGE_LAYERS, genesis_hash, lease_id, consumer, outer)
}

/// [`verify_frame`] for a part of `kind`.
pub fn verify_frame_for(
    kind: PartKind,
    genesis_hash: &[u8; 32],
    lease_id: u64,
    consumer: &[u8; 32],
    outer: &[u8],
) -> Result<(u64, Vec<u8>), PartError> {
    if outer.len() <= OUTER_HEADER_BYTES {
        return Err(PartError::Signature);
    }
    let scheme = outer[0];
    let signature = &outer[1..65];
    let not_after = u64::from_le_bytes(
        outer[65..OUTER_HEADER_BYTES]
            .try_into()
            .map_err(|_| PartError::Signature)?,
    );
    let sealed = &outer[OUTER_HEADER_BYTES..];
    let message = signed_message_for(kind, genesis_hash, lease_id, not_after, sealed);
    let valid = match scheme {
        SCHEME_ED25519 => {
            use ed25519_dalek::{Signature, VerifyingKey};
            let key = VerifyingKey::from_bytes(consumer).map_err(|_| PartError::Signature)?;
            let signature = Signature::from_slice(signature).map_err(|_| PartError::Signature)?;
            key.verify_strict(&message, &signature).is_ok()
        }
        SCHEME_SR25519 => {
            let key =
                schnorrkel::PublicKey::from_bytes(consumer).map_err(|_| PartError::Signature)?;
            let signature =
                schnorrkel::Signature::from_bytes(signature).map_err(|_| PartError::Signature)?;
            key.verify_simple(SR25519_CONTEXT, &message, &signature)
                .is_ok()
        }
        _ => false,
    };
    if !valid {
        return Err(PartError::Signature);
    }
    Ok((not_after, sealed.to_vec()))
}

/// Opens an outer frame (LY1, LY5): checks the consumer's signature, then opens and parses the
/// sealed part. The part's own `not_after` must equal the frame's, so the mailbox's clear value is
/// the one the Agent uses. `consumer` is the lease's recorded consumer key.
pub fn open_signed(
    private_key: &PrivateKey,
    genesis_hash: &[u8; 32],
    lease_id: u64,
    consumer: &[u8; 32],
    outer: &[u8],
) -> Result<LayersPart, PartError> {
    let (not_after, sealed) = verify_frame(genesis_hash, lease_id, consumer, outer)?;
    let part = open(private_key, genesis_hash, lease_id, &sealed)?;
    if part.not_after_unix != not_after {
        return Err(PartError::Signature);
    }
    Ok(part)
}

/// Opens the sealed layer part of `lease_id` with the Agent's key, then parses it.
pub fn open(
    private_key: &PrivateKey,
    genesis_hash: &[u8; 32],
    lease_id: u64,
    envelope: &[u8],
) -> Result<LayersPart, PartError> {
    let plain = open_plain(IMAGE_LAYERS, private_key, genesis_hash, lease_id, envelope)?;
    parse(&plain)
}

/// Opens the sealing of a part of `kind` and returns its plaintext, unparsed. The plaintext is
/// zeroed when it is dropped.
pub fn open_plain(
    kind: PartKind,
    private_key: &PrivateKey,
    genesis_hash: &[u8; 32],
    lease_id: u64,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PartError> {
    let info = info_for(kind, genesis_hash, lease_id);
    Ok(Zeroizing::new(
        hybridkem::open(private_key, &info, envelope).map_err(|_| PartError::Open)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [0xaa; 32];

    fn part_json(layers: &[(&str, u64)], grant_hex: &str) -> Vec<u8> {
        let layers: Vec<serde_json::Value> = layers
            .iter()
            .map(|(digest, size)| {
                serde_json::json!({
                    "digest": digest,
                    "blob": "11".repeat(32),
                    "object_id": "22".repeat(16),
                    "key": "33".repeat(32),
                    "size": size,
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "grant": grant_hex,
            "not_after_unix": 1_900_000_000u64,
            "nodes": [{"account": "44".repeat(32), "address": "203.0.113.7:7000"}],
            "layers": layers,
        }))
        .unwrap()
    }

    fn digest(byte: char) -> String {
        format!("sha256:{}", byte.to_string().repeat(64))
    }

    fn sealed_for(lease_id: u64, plain: &[u8]) -> (PrivateKey, Vec<u8>) {
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let info = layers_info(&GENESIS, lease_id);
        let envelope = hybridkem::seal(&public, &info, plain).unwrap();
        (private, envelope)
    }

    #[test]
    fn a_part_opens_for_its_lease_and_parses() {
        let plain = part_json(&[(&digest('a'), 10), (&digest('b'), 20)], "0102");
        let (private, envelope) = sealed_for(7, &plain);
        let part = open(&private, &GENESIS, 7, &envelope).unwrap();
        assert_eq!(part.grant, vec![1, 2]);
        assert_eq!(part.not_after_unix, 1_900_000_000);
        assert_eq!(part.layers.len(), 2);
        assert_eq!(part.layers[1].size, 20);
        assert_eq!(part.nodes.len(), 1);
        assert_eq!(part.nodes[0].address, "203.0.113.7:7000");
    }

    #[test]
    fn a_part_does_not_open_for_another_lease_or_genesis() {
        let plain = part_json(&[(&digest('a'), 10)], "01");
        let (private, envelope) = sealed_for(7, &plain);
        assert_eq!(
            open(&private, &GENESIS, 8, &envelope).err(),
            Some(PartError::Open)
        );
        assert_eq!(
            open(&private, &[0xbb; 32], 7, &envelope).err(),
            Some(PartError::Open)
        );
    }

    fn signed_outer(
        signing: &ed25519_dalek::SigningKey,
        lease_id: u64,
        not_after: u64,
        sealed: &[u8],
    ) -> Vec<u8> {
        use ed25519_dalek::Signer;
        let message = signed_message(&GENESIS, lease_id, not_after, sealed);
        let mut outer = vec![SCHEME_ED25519];
        outer.extend_from_slice(&signing.sign(&message).to_bytes());
        outer.extend_from_slice(&not_after.to_le_bytes());
        outer.extend_from_slice(sealed);
        outer
    }

    #[test]
    fn a_part_opens_only_with_its_consumers_signature_for_its_lease() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let consumer = signing.verifying_key().to_bytes();
        let plain = part_json(&[(&digest('a'), 10)], "01");
        let (private, sealed) = sealed_for(7, &plain);
        let outer = signed_outer(&signing, 7, 1_900_000_000, &sealed);
        let part = open_signed(&private, &GENESIS, 7, &consumer, &outer).unwrap();
        assert_eq!(part.layers.len(), 1);

        let other = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            open_signed(&private, &GENESIS, 7, &other, &outer).err(),
            Some(PartError::Signature)
        );
        assert_eq!(
            open_signed(&private, &GENESIS, 8, &consumer, &outer).err(),
            Some(PartError::Signature)
        );
        let mut tampered = outer.clone();
        tampered[64] ^= 1;
        assert_eq!(
            open_signed(&private, &GENESIS, 7, &consumer, &tampered).err(),
            Some(PartError::Signature)
        );
        let wrong_clear = signed_outer(&signing, 7, 1_800_000_000, &sealed);
        assert_eq!(
            open_signed(&private, &GENESIS, 7, &consumer, &wrong_clear).err(),
            Some(PartError::Signature)
        );
    }

    /// The shared frame vector: the Go mailbox writes it and checks it (ADR-077 Amendment 1, LY1).
    const SHARED_FRAME: &str = include_str!("../testdata/image-layers-frame.json");

    fn shared_field(name: &str) -> serde_json::Value {
        let value: serde_json::Value = serde_json::from_str(SHARED_FRAME).unwrap();
        value[name].clone()
    }

    fn shared_hex(name: &str) -> Vec<u8> {
        hex::decode(shared_field(name).as_str().unwrap()).unwrap()
    }

    #[test]
    fn the_shared_frame_vector_checks_the_same_bytes_as_go() {
        let genesis: [u8; 32] = shared_hex("genesis").try_into().unwrap();
        let consumer: [u8; 32] = shared_hex("consumer").try_into().unwrap();
        let lease_id = shared_field("lease_id").as_u64().unwrap();
        let not_after = shared_field("not_after").as_u64().unwrap();
        let frame = shared_hex("frame");
        let sealed = shared_hex("sealed");
        assert_eq!(shared_field("scheme").as_u64(), Some(0));
        assert_eq!(
            signed_message(&genesis, lease_id, not_after, &sealed),
            shared_hex("message")
        );
        let (checked_not_after, checked_sealed) =
            verify_frame(&genesis, lease_id, &consumer, &frame).unwrap();
        assert_eq!(checked_not_after, not_after);
        assert_eq!(checked_sealed, sealed);
        let mut other_lease = frame.clone();
        assert!(verify_frame(&genesis, lease_id + 1, &consumer, &other_lease).is_err());
        other_lease[OUTER_HEADER_BYTES] ^= 1;
        assert!(verify_frame(&genesis, lease_id, &consumer, &other_lease).is_err());
    }

    /// The Sr25519 example of the shared frame (LY5), written by the Agent's test: the same
    /// signed message, the scheme byte 1, and an Sr25519 signature by a fixed key.
    const SHARED_FRAME_SR25519: &str = include_str!("../testdata/image-layers-frame-sr25519.json");

    /// Writes the Sr25519 example when OPENINFRA_REGENERATE_IMAGE_LAYERS_FRAME=1 is set.
    #[test]
    fn write_the_shared_sr25519_frame_vector() {
        if std::env::var("OPENINFRA_REGENERATE_IMAGE_LAYERS_FRAME").as_deref() != Ok("1") {
            return;
        }
        let genesis = [0xaa; 32];
        let keypair = schnorrkel::MiniSecretKey::from_bytes(&[7u8; 32])
            .unwrap()
            .expand_to_keypair(schnorrkel::ExpansionMode::Ed25519);
        let consumer = keypair.public.to_bytes();
        let sealed = vec![0x42u8; 80];
        let not_after = 1_900_000_000u64;
        let message = signed_message(&genesis, 9, not_after, &sealed);
        let signature = keypair.sign_simple(SR25519_CONTEXT, &message).to_bytes();
        let mut frame = vec![SCHEME_SR25519];
        frame.extend_from_slice(&signature);
        frame.extend_from_slice(&not_after.to_le_bytes());
        frame.extend_from_slice(&sealed);
        let json = serde_json::json!({
            "genesis": hex::encode(genesis),
            "lease_id": 9,
            "consumer": hex::encode(consumer),
            "not_after": not_after,
            "scheme": 1,
            "sealed": hex::encode(&sealed),
            "message": hex::encode(&message),
            "signature": hex::encode(signature),
            "frame": hex::encode(&frame),
        });
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/image-layers-frame-sr25519.json"
        );
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&json).unwrap()),
        )
        .unwrap();
    }

    #[test]
    fn the_shared_sr25519_frame_vector_verifies() {
        let value: serde_json::Value = serde_json::from_str(SHARED_FRAME_SR25519).unwrap();
        let field = |name: &str| hex::decode(value[name].as_str().unwrap()).unwrap();
        let genesis: [u8; 32] = field("genesis").try_into().unwrap();
        let consumer: [u8; 32] = field("consumer").try_into().unwrap();
        let lease_id = value["lease_id"].as_u64().unwrap();
        let not_after = value["not_after"].as_u64().unwrap();
        assert_eq!(value["scheme"].as_u64(), Some(1));
        let frame = field("frame");
        let sealed = field("sealed");
        assert_eq!(
            signed_message(&genesis, lease_id, not_after, &sealed),
            field("message")
        );
        let (checked, checked_sealed) =
            verify_frame(&genesis, lease_id, &consumer, &frame).unwrap();
        assert_eq!(checked, not_after);
        assert_eq!(checked_sealed, sealed);
    }

    #[test]
    fn an_sr25519_consumer_delivers_a_part_and_an_unknown_scheme_does_not() {
        let genesis = [0xaa; 32];
        let keypair = schnorrkel::MiniSecretKey::from_bytes(&[7u8; 32])
            .unwrap()
            .expand_to_keypair(schnorrkel::ExpansionMode::Ed25519);
        let consumer = keypair.public.to_bytes();
        let sealed = vec![0x42u8; 80];
        let not_after = 1_900_000_000u64;
        let message = signed_message(&genesis, 9, not_after, &sealed);
        let signature = keypair.sign_simple(SR25519_CONTEXT, &message).to_bytes();
        let mut frame = vec![SCHEME_SR25519];
        frame.extend_from_slice(&signature);
        frame.extend_from_slice(&not_after.to_le_bytes());
        frame.extend_from_slice(&sealed);
        assert!(verify_frame(&genesis, 9, &consumer, &frame).is_ok());
        frame[0] = 2;
        assert!(verify_frame(&genesis, 9, &consumer, &frame).is_err());
    }

    #[test]
    fn a_layer_named_twice_is_refused() {
        let plain = part_json(&[(&digest('a'), 10), (&digest('a'), 10)], "01");
        assert_eq!(parse(&plain).err(), Some(PartError::Duplicate));
    }

    #[test]
    fn malformed_fields_are_refused_by_name() {
        assert_eq!(
            parse(&part_json(&[("sha256:xyz", 10)], "01")).err(),
            Some(PartError::Field)
        );
        assert_eq!(
            parse(&part_json(&[(&digest('a'), 0)], "01")).err(),
            Some(PartError::Field)
        );
        assert_eq!(parse(&part_json(&[], "")).err(), Some(PartError::Grant));
        let no_nodes = serde_json::json!({
            "grant": "01",
            "not_after_unix": 1u64,
            "nodes": [],
            "layers": [],
        });
        assert_eq!(
            parse(&serde_json::to_vec(&no_nodes).unwrap()).err(),
            Some(PartError::Nodes)
        );
        let twice = serde_json::json!({
            "grant": "01",
            "not_after_unix": 1u64,
            "nodes": [
                {"account": "44".repeat(32), "address": "203.0.113.7:7000"},
                {"account": "44".repeat(32), "address": "203.0.113.8:7000"}
            ],
            "layers": [],
        });
        assert_eq!(
            parse(&serde_json::to_vec(&twice).unwrap()).err(),
            Some(PartError::DuplicateNode)
        );
        assert_eq!(parse(b"not json").err(), Some(PartError::Shape));
    }

    #[test]
    fn the_part_is_bounded_in_size_and_in_layers() {
        // 513 layers of full entries are over the byte bound, which is refused first. The layer
        // count bound is the second line of defence for tiny entries.
        let too_many: Vec<(String, u64)> = (0..=MAX_LAYERS)
            .map(|i| (format!("sha256:{i:064x}"), 1))
            .collect();
        let refs: Vec<(&str, u64)> = too_many.iter().map(|(d, s)| (d.as_str(), *s)).collect();
        assert!(parse(&part_json(&refs, "01")).is_err());
        assert_eq!(
            parse(&vec![b' '; MAX_LAYERS_PART_BYTES + 1]).err(),
            Some(PartError::TooLarge)
        );
    }

    /// The shared log-grant frame vector: the Go mailbox writes it and checks it (ADR-068
    /// Amendment 2). The same bytes must verify as a log grant and must not verify as image layers.
    const SHARED_LOG_GRANT: &str = include_str!("../testdata/log-grant-frame.json");

    fn log_grant_field(name: &str) -> serde_json::Value {
        let value: serde_json::Value = serde_json::from_str(SHARED_LOG_GRANT).unwrap();
        value[name].clone()
    }

    fn log_grant_hex(name: &str) -> Vec<u8> {
        hex::decode(log_grant_field(name).as_str().unwrap()).unwrap()
    }

    #[test]
    fn the_shared_log_grant_vector_checks_the_same_bytes_as_go() {
        let genesis: [u8; 32] = log_grant_hex("genesis").try_into().unwrap();
        let consumer: [u8; 32] = log_grant_hex("consumer").try_into().unwrap();
        let lease_id = log_grant_field("lease_id").as_u64().unwrap();
        let not_after = log_grant_field("not_after").as_u64().unwrap();
        let frame = log_grant_hex("frame");
        let sealed = log_grant_hex("sealed");
        assert_eq!(log_grant_field("kind").as_str(), Some("log-grant"));
        assert_eq!(
            signed_message_for(LOG_GRANT, &genesis, lease_id, not_after, &sealed),
            log_grant_hex("message")
        );
        let (checked_not_after, checked_sealed) =
            verify_frame_for(LOG_GRANT, &genesis, lease_id, &consumer, &frame).unwrap();
        assert_eq!(checked_not_after, not_after);
        assert_eq!(checked_sealed, sealed);
    }

    /// The recipient key rides inside the sealed part, so the tenant's frame signature covers it: a
    /// changed byte (a swapped key), another lease or another tenant's key all fail the frame check
    /// before the part is opened.
    #[test]
    fn a_tampered_or_rebound_log_grant_frame_is_refused() {
        let genesis: [u8; 32] = log_grant_hex("genesis").try_into().unwrap();
        let consumer: [u8; 32] = log_grant_hex("consumer").try_into().unwrap();
        let lease_id = log_grant_field("lease_id").as_u64().unwrap();
        let frame = log_grant_hex("frame");
        assert!(verify_frame_for(LOG_GRANT, &genesis, lease_id, &consumer, &frame).is_ok());
        let mut swapped = frame.clone();
        let last = swapped.len() - 1;
        swapped[last] ^= 1;
        assert!(verify_frame_for(LOG_GRANT, &genesis, lease_id, &consumer, &swapped).is_err());
        assert!(
            verify_frame_for(LOG_GRANT, &genesis, lease_id + 1, &consumer, &frame).is_err(),
            "a frame of one lease must not verify for another"
        );
        let mut other_tenant = consumer;
        other_tenant[0] ^= 1;
        assert!(verify_frame_for(LOG_GRANT, &genesis, lease_id, &other_tenant, &frame).is_err());
    }

    /// A log-grant frame never verifies as image layers, and an image-layers frame never verifies
    /// as a log grant: the kinds have their own domains.
    #[test]
    fn a_frame_of_one_kind_does_not_verify_as_the_other() {
        let genesis: [u8; 32] = log_grant_hex("genesis").try_into().unwrap();
        let consumer: [u8; 32] = log_grant_hex("consumer").try_into().unwrap();
        let lease_id = log_grant_field("lease_id").as_u64().unwrap();
        let grant_frame = log_grant_hex("frame");
        assert!(verify_frame(&genesis, lease_id, &consumer, &grant_frame).is_err());
        let layers: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/image-layers-frame.json")).unwrap();
        let layers_frame = hex::decode(layers["frame"].as_str().unwrap()).unwrap();
        assert!(verify_frame_for(LOG_GRANT, &genesis, lease_id, &consumer, &layers_frame).is_err());
        assert_ne!(LOG_GRANT.info_domain, IMAGE_LAYERS.info_domain);
        assert_ne!(LOG_GRANT.signature_domain, IMAGE_LAYERS.signature_domain);
    }
}
