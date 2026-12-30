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

/// Most gateways one lease may name in the floor file (LH38). A new gateway past this is refused;
/// rows already kept are not dropped.
pub const MAX_GATEWAYS_PER_LEASE: usize = 4;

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
    #[error("the lease already has the most gateways the Agent keeps floors for")]
    TooManyGateways,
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

/// The sealed declaration payload (section 3a), one exact encoding shared with the Go side
/// (`gateway.EncodeDeclarationPayload`): version 1; label_len and label; suffix (16); lease
/// (u64 BE), port (u16 BE); genesis, account, gateway (32 each); revision and expiry (u64 BE);
/// composite_key_len (u16 BE) and key; signature_len (u16 BE) and signature. Nothing may follow.
/// Only the Composite65 key is accepted, so the largest declaration fits the frame limit.
pub const PAYLOAD_VERSION: u8 = 1;
const COMPOSITE65_PUBLIC_LEN: usize = 1984;
const COMPOSITE65_SIGNATURE_LEN: usize = 3373;

struct PayloadReader<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> PayloadReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SlotError> {
        if self.buf.len() - self.off < n {
            return Err(SlotError::Declaration("the payload is truncated".into()));
        }
        let out = &self.buf[self.off..self.off + n];
        self.off += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, SlotError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, SlotError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("two bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64, SlotError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("eight bytes"),
        ))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], SlotError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
}

/// Decodes the opened declaration in its one encoding. Anything else is refused.
pub fn parse_declaration(plain: &[u8]) -> Result<IngressDeclaration, SlotError> {
    if plain.len() > MAX_FRAME_BYTES {
        return Err(SlotError::Malformed);
    }
    let mut r = PayloadReader { buf: plain, off: 0 };
    if r.u8()? != PAYLOAD_VERSION {
        return Err(SlotError::Declaration("unknown payload version".into()));
    }
    let label_len = r.u8()? as usize;
    let label = std::str::from_utf8(r.take(label_len)?)
        .map_err(|_| SlotError::Declaration("the label is not text".into()))?
        .to_string();
    if !agent_core::gateway_ingress::valid_label(&label) {
        return Err(SlotError::Declaration("the label is not valid".into()));
    }
    let suffix = r.array::<SUFFIX_LEN>()?;
    let lease = r.u64()?;
    let port = r.u16()?;
    let genesis = r.array::<32>()?;
    let account = r.array::<32>()?;
    let gateway = r.array::<32>()?;
    let revision = r.u64()?;
    let expiry = r.u64()?;
    let key_len = r.u16()? as usize;
    if key_len != COMPOSITE65_PUBLIC_LEN {
        return Err(SlotError::Declaration(
            "only the Composite65 key is accepted".into(),
        ));
    }
    let composite_key = r.take(key_len)?.to_vec();
    let sig_len = r.u16()? as usize;
    if sig_len != COMPOSITE65_SIGNATURE_LEN {
        return Err(SlotError::Declaration(
            "the signature length is not Composite65's".into(),
        ));
    }
    let signature = r.take(sig_len)?.to_vec();
    if r.off != plain.len() {
        return Err(SlotError::Declaration("bytes follow the last field".into()));
    }
    Ok(IngressDeclaration {
        label,
        suffix,
        lease,
        port,
        genesis,
        account,
        gateway,
        revision,
        expiry,
        composite_key,
        signature,
    })
}

/// What a slot read gives back: the declaration, or a withdrawal (an expired declaration, or one
/// whose expiry block has passed). A withdrawal moves the floors and is not a declaration (LH28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    Declared(Box<DeclaredSlot>),
    /// A withdrawal: the gateway whose route ends (section 3a).
    Withdrawn {
        gateway: [u8; 32],
    },
}

/// A declaration the reader accepted, with the SHA-256 of the payload bytes it opened: the digest
/// the gateway's opening names (ADR-069 Amendment 5, section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredSlot {
    pub declaration: IngressDeclaration,
    pub payload_digest: [u8; 32],
    /// The frame's not_after, in Unix seconds: the route's end on the relay.
    pub not_after: u64,
}

/// Who signed a frame, and whose account it is: a frame is signed by the key in force for the account, which
/// is the account itself until its first change (ADR-044 Amendment 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signing {
    pub account: [u8; 32],
    pub signer: [u8; 32],
}

/// A slot's floor key: lease, slot, and the key that signed the frame.
type SlotKey = (u64, u8, [u8; 32]);

/// The floors of this Agent, kept on disk. Per (lease, slot, signer) the highest revision with the digest of its
/// sealed bytes (LH27), and per (lease, gateway, signer) the highest revision (LH22, section 3a). A replaced key
/// starts its own floors. The rows written before the key was kept carry no signer: they belong to the
/// account's own key, so they apply to a frame signed by the account and to no other.
#[derive(Debug)]
pub struct SlotFloors {
    path: PathBuf,
    slots: BTreeMap<SlotKey, (u64, [u8; 32])>,
    gateways: BTreeMap<(u64, [u8; 32], [u8; 32]), u64>,
    legacy_slots: BTreeMap<(u64, u8), (u64, [u8; 32])>,
    legacy_gateways: BTreeMap<(u64, [u8; 32]), u64>,
    /// The key whose frame opened each slot's line (ADR-044 Amendment 10): the line ends when that key's
    /// period is closed. A line with no record was opened under the account's own key.
    openers: BTreeMap<(u64, u8), [u8; 32]>,
}

#[derive(Deserialize, serde::Serialize)]
struct OpenerRow {
    lease: u64,
    slot: u8,
    signer: String,
}

#[derive(Deserialize, serde::Serialize)]
struct SlotRow {
    lease: u64,
    slot: u8,
    revision: u64,
    digest: String,
    /// The signing key of the row; absent in rows written before the key was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer: Option<String>,
}

#[derive(Deserialize, serde::Serialize)]
struct GatewayRow {
    lease: u64,
    gateway: String,
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer: Option<String>,
}

#[derive(Deserialize, serde::Serialize, Default)]
struct FloorFile {
    slots: Vec<SlotRow>,
    gateways: Vec<GatewayRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    openers: Vec<OpenerRow>,
}

/// How a slot's revision compares with its floor.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// Above the floor: read it and move the floor.
    New,
    /// The floor itself, same digest: read it again (a restart keeps the current declaration).
    Same,
}

impl SlotFloors {
    /// Loads the floors from `path`; a missing file is an empty set.
    pub fn open(path: &Path) -> Result<Self, SlotError> {
        let file: FloorFile = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| SlotError::Floor(format!("unreadable: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FloorFile::default(),
            Err(e) => return Err(SlotError::Floor(e.to_string())),
        };
        let mut slots = BTreeMap::new();
        let mut legacy_slots = BTreeMap::new();
        for r in file.slots {
            let digest = fixed_hex::<32>(&r.digest)
                .ok_or_else(|| SlotError::Floor("a digest is not 32 bytes".into()))?;
            match r.signer {
                Some(signer) => {
                    let signer = fixed_hex::<32>(&signer)
                        .ok_or_else(|| SlotError::Floor("a signer is not 32 bytes".into()))?;
                    slots.insert((r.lease, r.slot, signer), (r.revision, digest));
                }
                None => {
                    legacy_slots.insert((r.lease, r.slot), (r.revision, digest));
                }
            }
        }
        let mut gateways = BTreeMap::new();
        let mut legacy_gateways = BTreeMap::new();
        for r in file.gateways {
            let gw = fixed_hex::<32>(&r.gateway)
                .ok_or_else(|| SlotError::Floor("a gateway is not 32 bytes".into()))?;
            match r.signer {
                Some(signer) => {
                    let signer = fixed_hex::<32>(&signer)
                        .ok_or_else(|| SlotError::Floor("a signer is not 32 bytes".into()))?;
                    gateways.insert((r.lease, gw, signer), r.revision);
                }
                None => {
                    legacy_gateways.insert((r.lease, gw), r.revision);
                }
            }
        }
        let mut openers = BTreeMap::new();
        for r in file.openers {
            let signer = fixed_hex::<32>(&r.signer)
                .ok_or_else(|| SlotError::Floor("an opener is not 32 bytes".into()))?;
            openers.insert((r.lease, r.slot), signer);
        }
        Ok(Self {
            path: path.to_path_buf(),
            slots,
            gateways,
            openers,
            legacy_slots,
            legacy_gateways,
        })
    }

    /// The slot floor's entry for this signer, 0 when none is recorded. The account's own key also sees the
    /// rows written before the key was kept.
    fn slot_entry(&self, lease_id: u64, slot: u8, who: Signing) -> Option<(u64, [u8; 32])> {
        self.slots
            .get(&(lease_id, slot, who.signer))
            .copied()
            .or_else(|| {
                (who.signer == who.account)
                    .then(|| self.legacy_slots.get(&(lease_id, slot)).copied())
                    .flatten()
            })
    }

    /// The gateway floor's revision for this signer, 0 when none is recorded.
    pub fn gateway_floor(&self, lease_id: u64, gateway: &[u8; 32], who: Signing) -> u64 {
        self.gateways
            .get(&(lease_id, *gateway, who.signer))
            .copied()
            .or_else(|| {
                (who.signer == who.account)
                    .then(|| self.legacy_gateways.get(&(lease_id, *gateway)).copied())
                    .flatten()
            })
            .unwrap_or(0)
    }

    /// The slot floor's revision for this signer, 0 when none is recorded.
    pub fn slot_floor(&self, lease_id: u64, slot: u8, who: Signing) -> u64 {
        self.slot_entry(lease_id, slot, who)
            .map_or(0, |(rev, _)| rev)
    }

    /// Whether this signer's frame is the one the slot's floor was moved to: the declaration this Agent
    /// already applied, and no other.
    pub fn already_applied(
        &self,
        lease_id: u64,
        slot: u8,
        who: Signing,
        frame: &SlotFrame,
    ) -> bool {
        let digest: [u8; 32] = Sha256::digest(&frame.sealed).into();
        self.slot_entry(lease_id, slot, who) == Some((frame.revision, digest))
    }

    /// Compares a revision and digest with the slot floor of this signer: above it is New; equal with the same
    /// digest is Same; anything else is Stale.
    fn standing(
        &self,
        lease_id: u64,
        slot: u8,
        who: Signing,
        revision: u64,
        digest: &[u8; 32],
    ) -> Result<Standing, SlotError> {
        match self.slot_entry(lease_id, slot, who) {
            None => Ok(Standing::New),
            Some((floor, _)) if revision > floor => Ok(Standing::New),
            Some((floor, d)) if revision == floor && &d == digest => Ok(Standing::Same),
            Some(_) => Err(SlotError::Stale),
        }
    }

    /// Moves the slot and gateway floors of this signer up and saves them before returning. A failed save
    /// restores the old floors.
    fn accept(
        &mut self,
        lease_id: u64,
        slot: u8,
        gateway: &[u8; 32],
        who: Signing,
        revision: u64,
        digest: [u8; 32],
    ) -> Result<(), SlotError> {
        let key = (lease_id, *gateway, who.signer);
        // Counted per signing key: what a replaced key left does not take the new key's places.
        let mut named: std::collections::BTreeSet<[u8; 32]> = self
            .gateways
            .keys()
            .filter(|(l, _, signer)| *l == lease_id && *signer == who.signer)
            .map(|(_, gw, _)| *gw)
            .collect();
        if who.signer == who.account {
            named.extend(
                self.legacy_gateways
                    .keys()
                    .filter(|(l, _)| *l == lease_id)
                    .map(|(_, gw)| *gw),
            );
        }
        if !named.contains(gateway) && named.len() >= MAX_GATEWAYS_PER_LEASE {
            return Err(SlotError::TooManyGateways);
        }
        // LH36: the gateway floor only moves up, whichever slot the revision came from.
        let gateway_revision = self.gateway_floor(lease_id, gateway, who).max(revision);
        let old_slot = self
            .slots
            .insert((lease_id, slot, who.signer), (revision, digest));
        let old_gw = self.gateways.insert(key, gateway_revision);
        if let Err(e) = self.save() {
            match old_slot {
                Some(v) => self.slots.insert((lease_id, slot, who.signer), v),
                None => self.slots.remove(&(lease_id, slot, who.signer)),
            };
            match old_gw {
                Some(v) => self.gateways.insert(key, v),
                None => self.gateways.remove(&key),
            };
            return Err(e);
        }
        Ok(())
    }

    /// Drops the floors of a lease that ended, and saves.
    pub fn forget_lease(&mut self, lease_id: u64) -> Result<(), SlotError> {
        let before = (
            self.slots.len(),
            self.gateways.len(),
            self.legacy_slots.len(),
            self.legacy_gateways.len(),
            self.openers.len(),
        );
        self.slots.retain(|(lease, _, _), _| *lease != lease_id);
        self.gateways.retain(|(lease, _, _), _| *lease != lease_id);
        self.legacy_slots.retain(|(lease, _), _| *lease != lease_id);
        self.legacy_gateways
            .retain(|(lease, _), _| *lease != lease_id);
        self.openers.retain(|(lease, _), _| *lease != lease_id);
        let after = (
            self.slots.len(),
            self.gateways.len(),
            self.legacy_slots.len(),
            self.legacy_gateways.len(),
            self.openers.len(),
        );
        if before == after {
            return Ok(());
        }
        self.save()
    }

    /// The key whose frame opened the slot's line; None for a line with no record (the account's key).
    pub fn opener(&self, lease_id: u64, slot: u8) -> Option<[u8; 32]> {
        self.openers.get(&(lease_id, slot)).copied()
    }

    /// Records the key whose frame opened the slot's line, and saves it.
    pub fn set_opener(
        &mut self,
        lease_id: u64,
        slot: u8,
        signer: [u8; 32],
    ) -> Result<(), SlotError> {
        if self.openers.insert((lease_id, slot), signer) == Some(signer) {
            return Ok(());
        }
        self.save()
    }

    /// Forgets the slot's opener once its line is gone, and saves it.
    pub fn clear_opener(&mut self, lease_id: u64, slot: u8) -> Result<(), SlotError> {
        if self.openers.remove(&(lease_id, slot)).is_none() {
            return Ok(());
        }
        self.save()
    }

    fn save(&self) -> Result<(), SlotError> {
        let file = FloorFile {
            openers: self
                .openers
                .iter()
                .map(|((lease, slot), signer)| OpenerRow {
                    lease: *lease,
                    slot: *slot,
                    signer: hex::encode(signer),
                })
                .collect(),
            slots: self
                .slots
                .iter()
                .map(|((lease, slot, signer), (revision, digest))| SlotRow {
                    lease: *lease,
                    slot: *slot,
                    revision: *revision,
                    digest: hex::encode(digest),
                    signer: Some(hex::encode(signer)),
                })
                .chain(
                    self.legacy_slots
                        .iter()
                        .map(|((lease, slot), (revision, digest))| SlotRow {
                            lease: *lease,
                            slot: *slot,
                            revision: *revision,
                            digest: hex::encode(digest),
                            signer: None,
                        }),
                )
                .collect(),
            gateways: self
                .gateways
                .iter()
                .map(|((lease, gw, signer), revision)| GatewayRow {
                    lease: *lease,
                    gateway: hex::encode(gw),
                    revision: *revision,
                    signer: Some(hex::encode(signer)),
                })
                .chain(
                    self.legacy_gateways
                        .iter()
                        .map(|((lease, gw), revision)| GatewayRow {
                            lease: *lease,
                            gateway: hex::encode(gw),
                            revision: *revision,
                            signer: None,
                        }),
                )
                .collect(),
        };
        let bytes = serde_json::to_vec(&file).map_err(|e| SlotError::Floor(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut f = options.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, &self.path)?;
            fs::File::open(agent_core::keyfile::folder_of(&self.path))?.sync_all()?;
            Ok(())
        };
        write().map_err(|e| SlotError::Floor(e.to_string()))
    }
}

/// (#793): a declaration is sealed to the encryption key the gateway read when it was written, and that key
/// may have been replaced since. The current key is tried first, then each replaced key, newest first. Only a
/// key that does not open the declaration (`SlotError::Open`) moves on to the next one; every other refusal
/// is final, so a replaced key never changes a verdict that the current key would give.
#[allow(clippy::too_many_arguments)]
pub fn read_slot_with_keys(
    frame: &[u8],
    who: Signing,
    genesis: &[u8; 32],
    lease_id: u64,
    slot: u8,
    now: u64,
    head_block: u64,
    private_key: &PrivateKey,
    previous: &[PrivateKey],
    floors: &mut SlotFloors,
) -> Result<ReadOutcome, SlotError> {
    for key in std::iter::once(private_key).chain(previous.iter()) {
        match read_slot(
            frame, who, genesis, lease_id, slot, now, head_block, key, floors,
        ) {
            Err(SlotError::Open) => continue,
            other => return other,
        }
    }
    Err(SlotError::Open)
}

fn fixed_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    hex::decode(value).ok()?.try_into().ok()
}

/// Reads one slot end to end (LH22, LH27, LH28). The order: the frame, the slot's standing, the unseal,
/// the declaration's lease, revision and signing key, its composite check, then the floors. An
/// expired frame or an expiry block that has passed is a withdrawal: it moves the floors and comes back
/// as Withdrawn, not as a declaration.
#[allow(clippy::too_many_arguments)]
pub fn read_slot(
    frame: &[u8],
    who: Signing,
    genesis: &[u8; 32],
    lease_id: u64,
    slot: u8,
    now: u64,
    head_block: u64,
    private_key: &PrivateKey,
    floors: &mut SlotFloors,
) -> Result<ReadOutcome, SlotError> {
    let f = verify_frame(frame, &who.signer, genesis, lease_id, slot)?;
    let digest: [u8; 32] = Sha256::digest(&f.sealed).into();
    let standing = floors.standing(lease_id, slot, who, f.revision, &digest)?;
    let plain = open_declaration(private_key, genesis, lease_id, slot, &f.sealed)?;
    if plain.len() > MAX_FRAME_BYTES {
        return Err(SlotError::Malformed);
    }
    let d = parse_declaration(&plain)?;
    if d.lease != lease_id
        || d.revision != f.revision
        || d.genesis != *genesis
        // The declaration's account is the Ed25519 half of its composite key: the key that signed the frame.
        || d.account != who.signer
    {
        return Err(SlotError::Mismatch);
    }
    d.verify()
        .map_err(|e| SlotError::Declaration(e.to_string()))?;

    let gateway_floor = floors.gateway_floor(lease_id, &d.gateway, who);
    match standing {
        // LH36: a declaration older than the gateway's newest, from any slot, is refused whether
        // it declares or withdraws.
        Standing::New if f.revision <= gateway_floor => return Err(SlotError::Stale),
        // LH37: a copy of the slot's own declaration is current only while it is the gateway's newest.
        Standing::Same if f.revision != gateway_floor => return Err(SlotError::Stale),
        _ => {}
    }
    let withdrawn = f.not_after <= now || d.expiry <= head_block;
    if withdrawn {
        floors.accept(lease_id, slot, &d.gateway, who, f.revision, digest)?;
        return Ok(ReadOutcome::Withdrawn { gateway: d.gateway });
    }
    if standing == Standing::New {
        floors.accept(lease_id, slot, &d.gateway, who, f.revision, digest)?;
    }
    let payload_digest: [u8; 32] = Sha256::digest(&plain).into();
    Ok(ReadOutcome::Declared(Box::new(DeclaredSlot {
        declaration: d,
        payload_digest,
        not_after: f.not_after,
    })))
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A signing identity whose key is its account: the floors of an account that never changed its key.
    fn same(key: u8) -> Signing {
        Signing {
            account: [key; 32],
            signer: [key; 32],
        }
    }
    use agent_core::composite::{CompositeKeyPair, ParamSet};
    use agent_core::gateway_ingress::{suffix_of, INGRESS_CONTEXT};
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

    fn temp_floors(name: &str) -> (PathBuf, SlotFloors) {
        let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("floors.json");
        let _ = std::fs::remove_file(&path);
        let floors = SlotFloors::open(&path).unwrap();
        (dir, floors)
    }

    #[test]
    fn the_go_frame_vector_verifies() {
        let v = vector("ingress-frame-go.json");
        let consumer = hex32(&v, "consumer");
        let genesis = hex32(&v, "genesis");
        let frame = hex::decode(v["frame"].as_str().unwrap()).unwrap();
        let got = verify_frame(
            &frame,
            &consumer,
            &genesis,
            v["lease"].as_u64().unwrap(),
            v["slot"].as_u64().unwrap() as u8,
        )
        .unwrap();
        assert_eq!(
            (got.slot, got.revision, got.not_after),
            (2, 3, 1_900_000_000)
        );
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
    }

    #[test]
    fn an_sr25519_frame_is_refused_until_it_is_supported() {
        let v = vector("ingress-frame-go.json");
        let mut frame = hex::decode(v["frame"].as_str().unwrap()).unwrap();
        frame[0] = 1;
        assert_eq!(
            verify_frame(&frame, &hex32(&v, "consumer"), &hex32(&v, "genesis"), 9, 2),
            Err(SlotError::UnsupportedScheme)
        );
    }

    #[test]
    fn the_floors_survive_a_restart_and_the_same_declaration_is_read_again() {
        let (dir, mut floors) = temp_floors("slot-floors-restart");
        let gw = [7u8; 32];
        floors.accept(9, 2, &gw, same(7), 5, [1u8; 32]).unwrap();
        let reopened = SlotFloors::open(&floors.path).unwrap();
        assert_eq!(reopened.slot_floor(9, 2, same(7)), 5);
        assert_eq!(reopened.gateway_floor(9, &gw, same(7)), 5);
        assert_eq!(
            reopened.standing(9, 2, same(7), 5, &[1u8; 32]).unwrap(),
            Standing::Same
        );
        assert_eq!(
            reopened.standing(9, 2, same(7), 5, &[2u8; 32]),
            Err(SlotError::Stale),
            "the same revision with other bytes is stale"
        );
        assert_eq!(
            reopened.standing(9, 2, same(7), 4, &[1u8; 32]),
            Err(SlotError::Stale)
        );
        assert_eq!(
            reopened.standing(9, 2, same(7), 6, &[2u8; 32]).unwrap(),
            Standing::New
        );
        let mode = std::fs::metadata(&floors.path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The signed declaration of the vector, sealed to a fresh Agent key and framed with its own
    /// revision. A changed revision or expiry would break the composite signature, so the tests use
    /// the vector as it is signed and vary the frame's not_after only.
    pub(crate) fn sealed_frame(not_after: u64) -> (IngressDeclaration, Vec<u8>, PrivateKey) {
        let v = vector("ingress-payload-go.json");
        let frame_vector = vector("ingress-declaration-go.json");
        let seed = hex::decode(frame_vector["seed"].as_str().unwrap()).unwrap();
        let signer = SigningKey::from_bytes(&seed[..32].try_into().unwrap());
        let p = hex::decode(v["payload"].as_str().unwrap()).unwrap();
        let d = parse_declaration(&p).unwrap();
        assert_eq!(d.account, signer.verifying_key().to_bytes());
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let sealed = hybridkem::seal(&public, &seal_info(&d.genesis, d.lease, 0), &p).unwrap();
        let frame = frame_for(
            &signer, &d.genesis, d.lease, 0, d.revision, not_after, &sealed,
        );
        (d, frame, private)
    }

    /// A tenant with a key of its own, for the tests that need more declarations than the signed
    /// vector holds. It declares for lease 7.
    pub(crate) struct Tenant {
        key: CompositeKeyPair,
        frame_key: SigningKey,
        public: hybridkem::PublicKey,
        pub(crate) private: PrivateKey,
        pub(crate) genesis: [u8; 32],
    }

    impl Tenant {
        pub(crate) fn new() -> Self {
            let key = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
            let frame_key = SigningKey::from_bytes(key.seed()[..32].try_into().unwrap());
            let (public, private) = hybridkem::generate_keypair().unwrap();
            Self {
                key,
                frame_key,
                public,
                private,
                genesis: [6; 32],
            }
        }

        pub(crate) fn account(&self) -> [u8; 32] {
            self.frame_key.verifying_key().to_bytes()
        }

        pub(crate) fn frame(
            &self,
            slot: u8,
            revision: u64,
            gateway: [u8; 32],
            port: u16,
        ) -> Vec<u8> {
            let composite_key = self.key.public_key();
            let mut d = IngressDeclaration {
                label: "web".into(),
                suffix: suffix_of(&composite_key, "web"),
                lease: 7,
                port,
                genesis: self.genesis,
                account: self.account(),
                gateway,
                revision,
                expiry: 1_000_000,
                composite_key,
                signature: Vec::new(),
            };
            let message = d.message().unwrap();
            d.signature = self.key.sign(INGRESS_CONTEXT, &message).unwrap();
            let mut payload = vec![PAYLOAD_VERSION, 3];
            payload.extend_from_slice(b"web");
            payload.extend_from_slice(&d.suffix);
            payload.extend_from_slice(&d.lease.to_be_bytes());
            payload.extend_from_slice(&d.port.to_be_bytes());
            for part in [&d.genesis, &d.account, &d.gateway] {
                payload.extend_from_slice(part);
            }
            payload.extend_from_slice(&d.revision.to_be_bytes());
            payload.extend_from_slice(&d.expiry.to_be_bytes());
            for part in [&d.composite_key, &d.signature] {
                payload.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
                payload.extend_from_slice(part);
            }
            let sealed =
                hybridkem::seal(&self.public, &seal_info(&self.genesis, 7, slot), &payload)
                    .unwrap();
            frame_for(
                &self.frame_key,
                &self.genesis,
                7,
                slot,
                revision,
                4_000_000_000,
                &sealed,
            )
        }
    }

    #[test]
    fn the_payload_vector_decodes_to_the_signed_message_and_verifies() {
        let v = vector("ingress-payload-go.json");
        for (payload, message) in [
            ("payload", "message"),
            ("largest_payload", "largest_message"),
        ] {
            let p = hex::decode(v[payload].as_str().unwrap()).unwrap();
            let d = parse_declaration(&p).unwrap();
            assert_eq!(
                d.message().unwrap(),
                hex::decode(v[message].as_str().unwrap()).unwrap()
            );
            d.verify().unwrap();
        }
    }

    #[test]
    fn the_largest_declaration_sealed_stays_under_the_frame_limit() {
        let v = vector("ingress-payload-go.json");
        let p = hex::decode(v["largest_payload"].as_str().unwrap()).unwrap();
        let (public, _private) = hybridkem::generate_keypair().unwrap();
        let sealed = hybridkem::seal(&public, &seal_info(&[0u8; 32], 1, 0), &p).unwrap();
        assert!(FRAME_HEADER_LEN + sealed.len() <= MAX_FRAME_BYTES);
    }

    #[test]
    fn a_payload_with_extra_bytes_or_another_version_is_refused() {
        let v = vector("ingress-payload-go.json");
        let p = hex::decode(v["payload"].as_str().unwrap()).unwrap();
        let mut extra = p.clone();
        extra.push(0);
        assert!(parse_declaration(&extra).is_err());
        assert!(parse_declaration(&p[..p.len() - 1]).is_err());
        let mut version = p.clone();
        version[0] = 2;
        assert!(parse_declaration(&version).is_err());
    }

    /// (#793): a declaration sealed to the key the Agent held before a rotation is read after it, from the
    /// replaced keys. Only a key that does not open the declaration moves on; a key nobody replaced still refuses.
    #[test]
    fn a_declaration_sealed_before_a_rotation_is_read_with_the_replaced_key() {
        let v = vector("ingress-tenant-go.json");
        let consumer = hex32(&v, "consumer");
        let genesis = hex32(&v, "genesis");
        let lease = v["lease"].as_u64().unwrap();
        let slot = v["slot"].as_u64().unwrap() as u8;
        let frame = hex::decode(v["frame"].as_str().unwrap()).unwrap();
        let replaced = hybridkem::PrivateKey::from_seed(
            &hex::decode(v["agent_private"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let current = hybridkem::PrivateKey::from_seed(&[9; 32]).unwrap();

        let dir = std::env::temp_dir().join(format!("tenant-slot-rotated-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("floors.json");
        let _ = std::fs::remove_file(&path);
        let mut floors = SlotFloors::open(&path).unwrap();

        let outcome = read_slot_with_keys(
            &frame,
            Signing {
                account: consumer,
                signer: consumer,
            },
            &genesis,
            lease,
            slot,
            1_000,
            0,
            &current,
            std::slice::from_ref(&replaced),
            &mut floors,
        )
        .unwrap();
        assert!(
            matches!(outcome, ReadOutcome::Declared(_)),
            "a declaration sealed to a replaced key must still be read"
        );

        // A key nobody replaced does not open it, and it is still refused.
        let mut floors = SlotFloors::open(&dir.join("other.json")).unwrap();
        let refused = read_slot_with_keys(
            &frame,
            Signing {
                account: consumer,
                signer: consumer,
            },
            &genesis,
            lease,
            slot,
            1_000,
            0,
            &current,
            &[],
            &mut floors,
        );
        assert!(matches!(refused, Err(SlotError::Open)));
    }

    /// The declaration the tenant tool (tenantctl ingress publish) writes, opened by the Agent's
    /// own key and read with the Agent's reader, the way the Agent reads a slot.
    #[test]
    fn a_declaration_the_tenant_tool_publishes_is_read_by_the_agent() {
        let v = vector("ingress-tenant-go.json");
        let consumer = hex32(&v, "consumer");
        let genesis = hex32(&v, "genesis");
        let lease = v["lease"].as_u64().unwrap();
        let slot = v["slot"].as_u64().unwrap() as u8;
        let revision = v["revision"].as_u64().unwrap();
        let frame = hex::decode(v["frame"].as_str().unwrap()).unwrap();
        let agent_private = hybridkem::PrivateKey::from_seed(
            &hex::decode(v["agent_private"].as_str().unwrap()).unwrap(),
        )
        .unwrap();

        let dir = std::env::temp_dir().join(format!("tenant-slot-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("floors.json");
        let _ = std::fs::remove_file(&path);
        let mut floors = SlotFloors::open(&path).unwrap();

        let outcome = read_slot(
            &frame,
            Signing {
                account: consumer,
                signer: consumer,
            },
            &genesis,
            lease,
            slot,
            1_000,
            0,
            &agent_private,
            &mut floors,
        )
        .unwrap();
        let ReadOutcome::Declared(got) = outcome else {
            panic!("a current declaration was read as withdrawn");
        };
        assert_eq!(got.declaration.label, "shop");
        assert_eq!(got.declaration.lease, lease);
        assert_eq!(got.declaration.revision, revision);
        assert_eq!(got.declaration.port, 8080);
        assert_eq!(
            floors.gateway_floor(
                lease,
                &got.declaration.gateway,
                Signing {
                    account: consumer,
                    signer: consumer
                }
            ),
            revision
        );
        // The same copy read again (a restart) is still current: it is the gateway's newest.
        let again = read_slot(
            &frame,
            Signing {
                account: consumer,
                signer: consumer,
            },
            &genesis,
            lease,
            slot,
            1_000,
            0,
            &agent_private,
            &mut floors,
        );
        assert!(matches!(again, Ok(ReadOutcome::Declared(_))));
    }

    #[test]
    fn a_sealed_declaration_is_read_once_then_again_after_a_restart() {
        let (d, frame, private) = sealed_frame(4_000_000_000);
        let (dir, mut floors) = temp_floors("slot-read-restart");
        let out = read_slot(
            &frame,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            100,
            &private,
            &mut floors,
        )
        .unwrap();
        assert!(
            matches!(out, ReadOutcome::Declared(ref x) if x.declaration.revision == d.revision)
        );
        let mut restarted = SlotFloors::open(&floors.path).unwrap();
        let again = read_slot(
            &frame,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            100,
            &private,
            &mut restarted,
        )
        .unwrap();
        assert!(
            matches!(again, ReadOutcome::Declared(_)),
            "the current declaration survives a restart (LH27)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_expired_frame_is_a_withdrawal_and_moves_the_floor() {
        let (d, frame, private) = sealed_frame(500);
        let (dir, mut floors) = temp_floors("slot-withdrawn");
        let out = read_slot(
            &frame,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            100,
            &private,
            &mut floors,
        )
        .unwrap();
        assert_eq!(
            out,
            ReadOutcome::Withdrawn { gateway: d.gateway },
            "an expired frame is not Ok (LH28)"
        );
        assert_eq!(
            floors.slot_floor(
                d.lease,
                0,
                Signing {
                    account: d.account,
                    signer: d.account
                }
            ),
            d.revision,
            "the withdrawal moves the floor"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_declaration_past_its_expiry_block_is_a_withdrawal() {
        let (d, frame, private) = sealed_frame(4_000_000_000);
        let (dir, mut floors) = temp_floors("slot-expiry-block");
        let out = read_slot(
            &frame,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            d.expiry,
            &private,
            &mut floors,
        )
        .unwrap();
        assert!(matches!(out, ReadOutcome::Withdrawn { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_declaration_for_another_account_is_refused() {
        let (d, frame, private) = sealed_frame(4_000_000_000);
        let (dir, mut floors) = temp_floors("slot-other-account");
        let mut other = d.account;
        other[0] ^= 1;
        assert!(read_slot(
            &frame,
            Signing {
                account: other,
                signer: other
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            100,
            &private,
            &mut floors
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_same_gateway_at_the_same_revision_in_another_slot_is_refused() {
        let (d, frame, private) = sealed_frame(4_000_000_000);
        let (dir, mut floors) = temp_floors("slot-gateway-floor");
        read_slot(
            &frame,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            100,
            &private,
            &mut floors,
        )
        .unwrap();
        let copy_in_slot_1 = {
            let v = vector("ingress-payload-go.json");
            let frame_vector = vector("ingress-declaration-go.json");
            let seed = hex::decode(frame_vector["seed"].as_str().unwrap()).unwrap();
            let signer = SigningKey::from_bytes(&seed[..32].try_into().unwrap());
            let p = hex::decode(v["payload"].as_str().unwrap()).unwrap();
            let (public, _) = hybridkem::generate_keypair().unwrap();
            let _ = public;
            let sealed = hybridkem::seal(
                &hybridkem::generate_keypair().unwrap().0,
                &seal_info(&d.genesis, d.lease, 1),
                &p,
            )
            .unwrap();
            frame_for(
                &signer,
                &d.genesis,
                d.lease,
                1,
                d.revision,
                4_000_000_000,
                &sealed,
            )
        };
        let got = read_slot(
            &copy_in_slot_1,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            1,
            1_000,
            100,
            &private,
            &mut floors,
        );
        assert!(
            got.is_err(),
            "a copy at the gateway's floor revision in another slot is refused (LH22)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_gateway_floor_never_moves_down() {
        let (dir, mut floors) = temp_floors("gw-floor-down");
        let gw = [7u8; 32];
        floors.accept(9, 0, &gw, same(7), 8, [1; 32]).unwrap();
        floors.accept(9, 1, &gw, same(7), 3, [2; 32]).unwrap();
        assert_eq!(
            floors.gateway_floor(9, &gw, same(7)),
            8,
            "a lower revision lowered the gateway floor (LH36)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lease_keeps_floors_for_at_most_four_gateways() {
        let (dir, mut floors) = temp_floors("gw-cap");
        for i in 0..MAX_GATEWAYS_PER_LEASE as u8 {
            floors.accept(9, 0, &[i; 32], same(7), 1, [0; 32]).unwrap();
        }
        assert_eq!(
            floors.accept(9, 0, &[9; 32], same(7), 1, [0; 32]),
            Err(SlotError::TooManyGateways)
        );
        floors.accept(9, 0, &[0; 32], same(7), 2, [0; 32]).unwrap();
        assert_eq!(floors.gateway_floor(9, &[0; 32], same(7)), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_of_a_slot_below_the_gateway_floor_is_stale() {
        let (d, frame, private) = sealed_frame(4_000_000_000);
        let (dir, mut floors) = temp_floors("same-below-gw");
        read_slot(
            &frame,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            100,
            &private,
            &mut floors,
        )
        .unwrap();
        // A later declaration for the same gateway lands in another slot.
        floors
            .accept(
                d.lease,
                1,
                &d.gateway,
                Signing {
                    account: d.account,
                    signer: d.account,
                },
                d.revision + 5,
                [9; 32],
            )
            .unwrap();
        let again = read_slot(
            &frame,
            Signing {
                account: d.account,
                signer: d.account,
            },
            &d.genesis,
            d.lease,
            0,
            1_000,
            100,
            &private,
            &mut floors,
        );
        assert_eq!(
            again.err(),
            Some(SlotError::Stale),
            "an older copy came back as declared (LH37)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_gateway_holding_the_frame_cannot_open_the_declaration() {
        let (d, frame, private) = sealed_frame(4_000_000_000);
        let slot = frame[65];
        let checked = verify_frame(&frame, &d.account, &d.genesis, d.lease, slot)
            .expect("the frame is valid for its lease and slot");
        // The tenant's key opens it; a gateway's own key (not the recipient's) does not.
        let opened = open_declaration(&private, &d.genesis, d.lease, slot, &checked.sealed);
        assert!(opened.is_ok(), "the recipient opens the declaration");
        let (_, gateway_key) = hybridkem::generate_keypair().expect("keypair");
        let refused = open_declaration(&gateway_key, &d.genesis, d.lease, slot, &checked.sealed);
        assert!(matches!(refused, Err(SlotError::Open)), "{refused:?}");
    }
}

/// A floor file with a bare name has an empty parent. Saving it must sync the current folder.
#[cfg(test)]
mod bare_name_tests {
    use super::*;

    #[test]
    fn a_floor_file_with_a_bare_name_is_saved() {
        struct Removed(std::path::PathBuf);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let name = format!("floors-bare-{}.json", std::process::id());
        let _cleanup = Removed(name.clone().into());
        let floors = SlotFloors::open(Path::new(&name)).expect("open");
        floors.save().expect("saved for a bare name");
    }
}
