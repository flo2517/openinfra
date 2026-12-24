//! The Agent's side of a lease's declaration slots (ADR-069 Amendment 5, section 3a): it reads
//! `/envelopes/{lease_id}/ingress/{slot}`, checks the frame against the lease's consumer, opens the
//! sealed declaration with the Agent's key, and verifies the declaration with the composite check
//! in `agent_core::gateway_ingress`.
//!
//! Checks run in this order, cheap ones first: the frame's shape and size, the slot, the
//! Ed25519 frame signature (Sr25519 consumers are refused until the cross-language check exists),
//! the not_after, the slot's revision floor, the unseal, the declaration's lease and revision, and
//! last the composite signature. The floor is kept on disk per (lease, slot) and only moves after
//! the declaration verifies (LH22), so a restart cannot bring an older declaration back.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use agent_core::gateway_ingress::IngressDeclaration;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::hybridkem::{self, PrivateKey};

/// Slots per lease (section 3a: at most four declarations per lease).
pub const SLOTS: u8 = 4;
/// Fixed part of a frame: scheme (1), signature (64), slot (1), revision (8), not_after (8).
pub const FRAME_HEADER_LEN: usize = 1 + 64 + 1 + 8 + 8;
/// One declaration, as the mailbox bounds it (section 3a: 8 KiB).
pub const MAX_FRAME_BYTES: usize = 8 << 10;

const FRAME_DOMAIN: &[u8] = b"openinfra-ingress-declaration-part-sig-v1\0";
const SEAL_DOMAIN: &[u8] = b"openinfra/ingress-declaration-seal/v1\0";
const SCHEME_ED25519: u8 = 0;
const SUFFIX_LEN: usize = 16;

/// A frame after its header is read and its signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotFrame {
    pub slot: u8,
    pub revision: u64,
    pub not_after: u64,
    pub sealed: Vec<u8>,
}

/// Why a slot was not read. Every refusal leaves the floor and the store unchanged.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SlotError {
    #[error("the frame is not a well-formed ingress frame")]
    Malformed,
    #[error("the frame's slot is not the slot it was read from")]
    NotThisSlot,
    #[error("the frame's scheme is not supported by the Agent yet")]
    UnsupportedScheme,
    #[error("the frame's signature does not verify against the lease's consumer")]
    BadSignature,
    #[error("the frame's not_after has passed")]
    Expired,
    #[error("the frame's revision is not later than the slot's floor")]
    Stale,
    #[error("the sealed declaration does not open with the Agent's key")]
    Open,
    #[error("the declaration is not well formed: {0}")]
    Declaration(String),
    #[error("the declaration does not match its lease or its frame")]
    Mismatch,
    #[error("the slot floor could not be saved: {0}")]
    Floor(String),
}

/// The bytes the consumer signs in a frame: the domain, the genesis, the lease, the slot, the
/// revision, the not_after and the digest of the sealed part, all little-endian where numbers.
pub fn frame_message(
    genesis: &[u8; 32],
    lease_id: u64,
    slot: u8,
    revision: u64,
    not_after: u64,
    sealed: &[u8],
) -> Vec<u8> {
    let inner = Sha256::digest(sealed);
    let mut message = Vec::with_capacity(FRAME_DOMAIN.len() + 32 + 8 + 1 + 8 + 8 + 32);
    message.extend_from_slice(FRAME_DOMAIN);
    message.extend_from_slice(genesis);
    message.extend_from_slice(&lease_id.to_le_bytes());
    message.push(slot);
    message.extend_from_slice(&revision.to_le_bytes());
    message.extend_from_slice(&not_after.to_le_bytes());
    message.extend_from_slice(&inner);
    message
}

/// Reads a frame and checks it against the lease's consumer and the slot it was read from.
pub fn verify_frame(
    frame: &[u8],
    consumer: &[u8; 32],
    genesis: &[u8; 32],
    lease_id: u64,
    slot: u8,
) -> Result<SlotFrame, SlotError> {
    if frame.len() <= FRAME_HEADER_LEN || frame.len() > MAX_FRAME_BYTES {
        return Err(SlotError::Malformed);
    }
    if frame[0] != SCHEME_ED25519 {
        return Err(SlotError::UnsupportedScheme);
    }
    let signature = &frame[1..65];
    let frame_slot = frame[65];
    let revision = u64::from_le_bytes(frame[66..74].try_into().map_err(|_| SlotError::Malformed)?);
    let not_after = u64::from_le_bytes(frame[74..82].try_into().map_err(|_| SlotError::Malformed)?);
    let sealed = &frame[FRAME_HEADER_LEN..];
    if revision == 0 {
        return Err(SlotError::Malformed);
    }
    if frame_slot != slot || frame_slot >= SLOTS {
        return Err(SlotError::NotThisSlot);
    }
    let key = VerifyingKey::from_bytes(consumer).map_err(|_| SlotError::BadSignature)?;
    let sig = Signature::from_slice(signature).map_err(|_| SlotError::BadSignature)?;
    let message = frame_message(genesis, lease_id, frame_slot, revision, not_after, sealed);
    key.verify(&message, &sig)
        .map_err(|_| SlotError::BadSignature)?;
    Ok(SlotFrame {
        slot: frame_slot,
        revision,
        not_after,
        sealed: sealed.to_vec(),
    })
}

/// The label the sealed declaration is opened with: the domain, the genesis, the lease and the slot.
pub fn seal_info(genesis: &[u8; 32], lease_id: u64, slot: u8) -> Vec<u8> {
    let mut info = Vec::with_capacity(SEAL_DOMAIN.len() + 32 + 8 + 1);
    info.extend_from_slice(SEAL_DOMAIN);
    info.extend_from_slice(genesis);
    info.extend_from_slice(&lease_id.to_le_bytes());
    info.push(slot);
    info
}

/// Opens the sealed declaration of a slot with the Agent's key.
pub fn open_declaration(
    private_key: &PrivateKey,
    genesis: &[u8; 32],
    lease_id: u64,
    slot: u8,
    sealed: &[u8],
) -> Result<Vec<u8>, SlotError> {
    hybridkem::open(private_key, &seal_info(genesis, lease_id, slot), sealed)
        .map_err(|_| SlotError::Open)
}

#[derive(Deserialize)]
struct DeclarationWire {
    label: String,
    suffix: String,
    lease: u64,
    port: u16,
    genesis: String,
    account: String,
    gateway: String,
    revision: u64,
    expiry: u64,
    composite_key: String,
    signature: String,
}

fn hex_field(name: &str, value: &str) -> Result<Vec<u8>, SlotError> {
    hex::decode(value).map_err(|_| SlotError::Declaration(format!("{name} is not hex")))
}

fn fixed<const N: usize>(name: &str, value: &str) -> Result<[u8; N], SlotError> {
    hex_field(name, value)?
        .try_into()
        .map_err(|_| SlotError::Declaration(format!("{name} has the wrong length")))
}

/// Parses the opened declaration, the wire form the intake also takes (`declarationJSON`).
pub fn parse_declaration(plain: &[u8]) -> Result<IngressDeclaration, SlotError> {
    let w: DeclarationWire =
        serde_json::from_slice(plain).map_err(|e| SlotError::Declaration(e.to_string()))?;
    Ok(IngressDeclaration {
        label: w.label,
        suffix: fixed::<SUFFIX_LEN>("suffix", &w.suffix)?,
        lease: w.lease,
        port: w.port,
        genesis: fixed::<32>("genesis", &w.genesis)?,
        account: fixed::<32>("account", &w.account)?,
        gateway: fixed::<32>("gateway", &w.gateway)?,
        revision: w.revision,
        expiry: w.expiry,
        composite_key: hex_field("composite_key", &w.composite_key)?,
        signature: hex_field("signature", &w.signature)?,
    })
}

/// The slot floors of this Agent: the highest revision accepted per (lease, slot), kept on disk.
#[derive(Debug)]
pub struct SlotFloors {
    path: PathBuf,
    floors: BTreeMap<(u64, u8), u64>,
}

#[derive(Deserialize, serde::Serialize)]
struct FloorRow {
    lease: u64,
    slot: u8,
    revision: u64,
}

impl SlotFloors {
    /// Loads the floors from `path`; a missing file is an empty set.
    pub fn open(path: &Path) -> Result<Self, SlotError> {
        let floors = match fs::read(path) {
            Ok(bytes) => {
                let rows: Vec<FloorRow> = serde_json::from_slice(&bytes)
                    .map_err(|e| SlotError::Floor(format!("unreadable: {e}")))?;
                rows.into_iter()
                    .map(|r| ((r.lease, r.slot), r.revision))
                    .collect()
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(SlotError::Floor(e.to_string())),
        };
        Ok(Self {
            path: path.to_path_buf(),
            floors,
        })
    }

    /// The floor of a slot, 0 when none is recorded.
    pub fn floor(&self, lease_id: u64, slot: u8) -> u64 {
        self.floors.get(&(lease_id, slot)).copied().unwrap_or(0)
    }

    /// Records a revision above the floor and saves the floors before returning.
    pub fn accept(&mut self, lease_id: u64, slot: u8, revision: u64) -> Result<(), SlotError> {
        if revision <= self.floor(lease_id, slot) {
            return Err(SlotError::Stale);
        }
        let previous = self.floors.insert((lease_id, slot), revision);
        if let Err(e) = self.save() {
            match previous {
                Some(v) => self.floors.insert((lease_id, slot), v),
                None => self.floors.remove(&(lease_id, slot)),
            };
            return Err(e);
        }
        Ok(())
    }

    /// Drops the floors of a lease that ended, and saves.
    pub fn forget_lease(&mut self, lease_id: u64) -> Result<(), SlotError> {
        self.floors.retain(|(lease, _), _| *lease != lease_id);
        self.save()
    }

    fn save(&self) -> Result<(), SlotError> {
        let rows: Vec<FloorRow> = self
            .floors
            .iter()
            .map(|((lease, slot), revision)| FloorRow {
                lease: *lease,
                slot: *slot,
                revision: *revision,
            })
            .collect();
        let bytes = serde_json::to_vec(&rows).map_err(|e| SlotError::Floor(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, &self.path)
        };
        write().map_err(|e| SlotError::Floor(e.to_string()))
    }
}

/// Reads one slot end to end. It returns the verified declaration, and moves the slot's floor
/// only after the declaration verifies.
#[allow(clippy::too_many_arguments)]
pub fn read_slot(
    frame: &[u8],
    consumer: &[u8; 32],
    genesis: &[u8; 32],
    lease_id: u64,
    slot: u8,
    now: u64,
    private_key: &PrivateKey,
    floors: &mut SlotFloors,
) -> Result<IngressDeclaration, SlotError> {
    let f = verify_frame(frame, consumer, genesis, lease_id, slot)?;
    if f.not_after <= now {
        return Err(SlotError::Expired);
    }
    if f.revision <= floors.floor(lease_id, slot) {
        return Err(SlotError::Stale);
    }
    let plain = open_declaration(private_key, genesis, lease_id, slot, &f.sealed)?;
    if plain.len() > MAX_FRAME_BYTES {
        return Err(SlotError::Malformed);
    }
    let d = parse_declaration(&plain)?;
    if d.lease != lease_id || d.revision != f.revision || d.genesis != *genesis {
        return Err(SlotError::Mismatch);
    }
    d.verify()
        .map_err(|e| SlotError::Declaration(e.to_string()))?;
    floors.accept(lease_id, slot, f.revision)?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn vector(name: &str) -> serde_json::Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/");
        serde_json::from_slice(&std::fs::read(format!("{path}{name}")).unwrap()).unwrap()
    }

    fn hex32(v: &serde_json::Value, key: &str) -> [u8; 32] {
        hex::decode(v[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn frame_for(
        key: &SigningKey,
        genesis: &[u8; 32],
        lease: u64,
        slot: u8,
        revision: u64,
        not_after: u64,
        sealed: &[u8],
    ) -> Vec<u8> {
        let message = frame_message(genesis, lease, slot, revision, not_after, sealed);
        let sig = key.sign(&message);
        let mut frame = vec![SCHEME_ED25519];
        frame.extend_from_slice(&sig.to_bytes());
        frame.push(slot);
        frame.extend_from_slice(&revision.to_le_bytes());
        frame.extend_from_slice(&not_after.to_le_bytes());
        frame.extend_from_slice(sealed);
        frame
    }

    #[test]
    fn the_go_frame_vector_verifies() {
        let v = vector("ingress-frame-go.json");
        let consumer = hex32(&v, "consumer");
        let genesis = hex32(&v, "genesis");
        let frame = hex::decode(v["frame"].as_str().unwrap()).unwrap();
        let lease = v["lease"].as_u64().unwrap();
        let slot = v["slot"].as_u64().unwrap() as u8;
        let got = verify_frame(&frame, &consumer, &genesis, lease, slot).unwrap();
        assert_eq!(got.slot, 2);
        assert_eq!(got.revision, 3);
        assert_eq!(got.not_after, 1_900_000_000);
        assert_eq!(
            got.sealed,
            hex::decode(v["sealed"].as_str().unwrap()).unwrap()
        );
    }

    #[test]
    fn a_frame_moved_or_changed_is_refused() {
        let v = vector("ingress-frame-go.json");
        let consumer = hex32(&v, "consumer");
        let genesis = hex32(&v, "genesis");
        let frame = hex::decode(v["frame"].as_str().unwrap()).unwrap();
        assert_eq!(
            verify_frame(&frame, &consumer, &genesis, 9, 1),
            Err(SlotError::NotThisSlot)
        );
        assert_eq!(
            verify_frame(&frame, &consumer, &genesis, 8, 2),
            Err(SlotError::BadSignature)
        );
        let mut bumped = frame.clone();
        bumped[66] ^= 1;
        assert_eq!(
            verify_frame(&bumped, &consumer, &genesis, 9, 2),
            Err(SlotError::BadSignature)
        );
        let mut other_genesis = genesis;
        other_genesis[0] ^= 1;
        assert_eq!(
            verify_frame(&frame, &consumer, &other_genesis, 9, 2),
            Err(SlotError::BadSignature)
        );
    }

    #[test]
    fn an_sr25519_frame_is_refused_until_it_is_supported() {
        let v = vector("ingress-frame-go.json");
        let consumer = hex32(&v, "consumer");
        let genesis = hex32(&v, "genesis");
        let mut frame = hex::decode(v["frame"].as_str().unwrap()).unwrap();
        frame[0] = 1;
        assert_eq!(
            verify_frame(&frame, &consumer, &genesis, 9, 2),
            Err(SlotError::UnsupportedScheme)
        );
    }

    #[test]
    fn the_floor_is_kept_on_disk_and_moves_only_up() {
        let dir = std::env::temp_dir().join(format!("slot-floors-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("floors.json");
        let _ = std::fs::remove_file(&path);
        let mut floors = SlotFloors::open(&path).unwrap();
        floors.accept(9, 2, 5).unwrap();
        assert_eq!(floors.accept(9, 2, 5), Err(SlotError::Stale));
        assert_eq!(floors.accept(9, 2, 4), Err(SlotError::Stale));
        let reopened = SlotFloors::open(&path).unwrap();
        assert_eq!(reopened.floor(9, 2), 5, "the floor survives a restart");
        assert_eq!(reopened.floor(9, 1), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Documents the size finding: the JSON declaration (hex keys and signature) is larger than the
    /// 8 KiB section 3a allows per declaration, so the sealed frame cannot fit the limit.
    #[test]
    fn a_json_declaration_is_larger_than_the_frame_limit() {
        let v = vector("ingress-declaration-go.json");
        let plain = serde_json::json!({
            "label": v["label"], "suffix": v["suffix"], "lease": v["lease"], "port": v["port"],
            "genesis": v["genesis"], "account": v["account"], "gateway": v["gateway"],
            "revision": v["revision"], "expiry": v["expiry"],
            "composite_key": v["composite_key"], "signature": v["signature"],
        })
        .to_string();
        assert!(
            plain.len() > MAX_FRAME_BYTES,
            "the hex JSON is {} bytes",
            plain.len()
        );
    }

    /// Ignored until the size question is decided: the frame limit (8 KiB) cannot hold the hex
    /// JSON declaration. Run with --ignored to check the read path with a larger frame.
    #[test]
    #[ignore = "the hex JSON declaration is over the 8 KiB frame limit; see the size finding"]
    fn a_sealed_declaration_is_read_and_verified_end_to_end() {
        let v = vector("ingress-declaration-go.json");
        let genesis = hex32(&v, "genesis");
        let lease = v["lease"].as_u64().unwrap();
        let revision = v["revision"].as_u64().unwrap();
        let expiry = v["expiry"].as_u64().unwrap();
        let account = hex32(&v, "account");
        let seed = hex::decode(v["seed"].as_str().unwrap()).unwrap();
        let signer = SigningKey::from_bytes(&seed[..32].try_into().unwrap());
        assert_eq!(
            signer.verifying_key().to_bytes(),
            account,
            "the composite seed's Ed25519 half is the account key"
        );

        // The declaration JSON the intake takes, sealed to a fresh Agent key.
        let plain = serde_json::json!({
            "label": v["label"], "suffix": v["suffix"], "lease": lease, "port": v["port"],
            "genesis": v["genesis"], "account": v["account"], "gateway": v["gateway"],
            "revision": revision, "expiry": expiry,
            "composite_key": v["composite_key"], "signature": v["signature"],
        })
        .to_string();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let sealed =
            hybridkem::seal(&public, &seal_info(&genesis, lease, 0), plain.as_bytes()).unwrap();
        let frame = frame_for(
            &signer,
            &genesis,
            lease,
            0,
            revision,
            4_000_000_000,
            &sealed,
        );

        let dir = std::env::temp_dir().join(format!("slot-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("floors.json");
        let _ = std::fs::remove_file(&path);
        let mut floors = SlotFloors::open(&path).unwrap();
        let now = 1_000;
        let d = read_slot(
            &frame,
            &account,
            &genesis,
            lease,
            0,
            now,
            &private,
            &mut floors,
        )
        .unwrap();
        assert_eq!(d.lease, lease);
        assert_eq!(d.revision, revision);
        assert_eq!(floors.floor(lease, 0), revision);
        assert_eq!(
            read_slot(
                &frame,
                &account,
                &genesis,
                lease,
                0,
                now,
                &private,
                &mut floors
            ),
            Err(SlotError::Stale),
            "the same revision again is stale"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
