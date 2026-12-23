//! ADR-065 §3 and §4: the peer record, one direction of one pair of a mesh.
//!
//! The contract is `protocol/proto/openinfra/mesh/v1/mesh.proto`. A record
//! tells its recipient where the sender's WireGuard socket is and, from the
//! member with the lower slot, carries the encapsulation both derive their
//! pre-shared key from. Only the recipient can read the address; only the
//! sender lease's provider can have written the record. Nothing here logs or
//! reports an address.

use std::net::{IpAddr, SocketAddr};

use agent_core::identity::IdentityManager;
use agent_mesh::controller::{BLOCK_TIME, MAX_FINALITY_LAG};
use agent_mesh::secret::Key;
use ed25519_dalek::{Signature, VerifyingKey};
use prost::Message;
use sha2::{Digest, Sha256};

use crate::hybridkem::{self, PrivateKey, PublicKey};

/// The wire messages, generated from the contract.
pub mod wire {
    include!(concat!(env!("OUT_DIR"), "/openinfra.mesh.v1.rs"));
}

/// How long a record is valid from the sender's finalized head: about an hour.
pub const LIFETIME_BLOCKS: u64 = 3_600 / BLOCK_TIME.as_secs();
/// The furthest deadline a recipient takes: the sender's finalized head can be
/// ahead of the recipient's by the finality bound.
pub const MAX_VALIDITY_BLOCKS: u64 = LIFETIME_BLOCKS + MAX_FINALITY_LAG;
pub const MAX_RECORD_BYTES: usize = 8 * 1024;
/// Every plaintext is padded to this, so that a mailbox cannot tell from the
/// size what kind of address is inside, or whether there is one.
const PLAINTEXT_BYTES: usize = 1280;

const FETCH_DOMAIN: &[u8] = b"openinfra-peer-record-get-v1\0";
const SIGNATURE_DOMAIN: &[u8] = b"openinfra-peer-record-sig-v1\0";
const SEAL_DOMAIN: &[u8] = b"openinfra-peer-record-v1\0";
const PSK_DOMAIN: &[u8] = b"openinfra-mesh-psk-v1\0";
const PSK_CONTEXT: &[u8] = b"wireguard preshared key";

/// What both ends know of one direction of a pair from finalized state. A
/// record is built for exactly this and refused under anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Direction {
    pub genesis: [u8; 32],
    pub consumer: [u8; 32],
    pub network_tag: [u8; 32],
    pub sender_lease_id: u64,
    pub recipient_lease_id: u64,
    pub sender_key: [u8; 32],
    pub recipient_key: [u8; 32],
}

impl Direction {
    fn header(&self, domain: &[u8], sequence: u64, deadline_block: u64) -> Vec<u8> {
        [
            domain,
            &self.genesis,
            &self.consumer,
            &self.network_tag,
            &self.sender_lease_id.to_le_bytes(),
            &self.recipient_lease_id.to_le_bytes(),
            &self.sender_key,
            &self.recipient_key,
            &sequence.to_le_bytes(),
            &deadline_block.to_le_bytes(),
        ]
        .concat()
    }

    fn signed(&self, sequence: u64, deadline_block: u64, sealed: &[u8]) -> Vec<u8> {
        let mut message = self.header(SIGNATURE_DOMAIN, sequence, deadline_block);
        message.extend_from_slice(&Sha256::digest(sealed));
        message
    }

    /// The `info` of the pair's pre-shared key. `self` is the direction from
    /// the lower slot to the higher one, on both sides.
    pub(crate) fn psk_info(&self) -> Vec<u8> {
        [
            PSK_DOMAIN,
            &self.genesis,
            &self.consumer,
            &self.network_tag,
            &self.sender_lease_id.to_le_bytes(),
            &self.recipient_lease_id.to_le_bytes(),
            &self.sender_key,
            &self.recipient_key,
        ]
        .concat()
    }

    /// The lower slot's side of §4: a new pre-shared key and its encapsulation.
    pub fn encapsulate_psk(&self, higher: &PublicKey) -> Result<(Vec<u8>, Key), String> {
        let (encapsulation, secret) = hybridkem::export_to(higher, &self.psk_info(), PSK_CONTEXT)
            .map_err(|error| error.to_string())?;
        Ok((encapsulation, Key(secret)))
    }

    /// The higher slot's side.
    pub fn decapsulate_psk(&self, own: &PrivateKey, encapsulation: &[u8]) -> Result<Key, Refusal> {
        hybridkem::export_from(own, &self.psk_info(), PSK_CONTEXT, encapsulation)
            .map(Key)
            .map_err(|_| Refusal::Sealed)
    }
}

/// Builds the record for `direction`, signed by the provider key.
pub async fn seal<I: IdentityManager>(
    identity: &I,
    direction: &Direction,
    sequence: u64,
    deadline_block: u64,
    recipient: &PublicKey,
    endpoint: Option<SocketAddr>,
    encapsulation: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let mut secret = wire::PeerRecordSecret {
        ip: match endpoint.map(|e| e.ip()) {
            Some(IpAddr::V4(ip)) => ip.octets().to_vec(),
            Some(IpAddr::V6(ip)) => ip.octets().to_vec(),
            None => Vec::new(),
        },
        port: endpoint.map_or(0, |e| u32::from(e.port())),
        psk_encapsulation: encapsulation.map(<[u8]>::to_vec).unwrap_or_default(),
        padding: Vec::new(),
    };
    pad(&mut secret)?;
    let info = direction.header(SEAL_DOMAIN, sequence, deadline_block);
    let sealed = hybridkem::seal(recipient, &info, &secret.encode_to_vec())
        .map_err(|error| error.to_string())?;
    let signature = identity
        .sign(&direction.signed(sequence, deadline_block, &sealed))
        .await
        .map_err(|error| error.to_string())?;
    let record = wire::PeerRecord {
        consumer: direction.consumer.to_vec(),
        network_tag: direction.network_tag.to_vec(),
        sender_lease_id: direction.sender_lease_id,
        recipient_lease_id: direction.recipient_lease_id,
        wg_public_key: direction.sender_key.to_vec(),
        recipient_wg_public_key: direction.recipient_key.to_vec(),
        sequence,
        deadline_block,
        sealed,
        signature,
    };
    Ok(record.encode_to_vec())
}

fn pad(secret: &mut wire::PeerRecordSecret) -> Result<(), String> {
    // A field costs its tag and length as well as its bytes; with this much to
    // fill, the length takes two bytes.
    let fill = PLAINTEXT_BYTES
        .checked_sub(secret.encoded_len() + 3)
        .filter(|&fill| fill >= 128)
        .ok_or("peer record secret is larger than its padded size")?;
    secret.padding = vec![0; fill];
    Ok(())
}

/// Why a record is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("unreadable or oversize")]
    Malformed,
    #[error("built for another network, lease or key")]
    NotThisDirection,
    #[error("deadline passed")]
    Expired,
    #[error("deadline too far ahead")]
    TooLong,
    #[error("not signed by the sender lease's provider")]
    Signature,
    #[error("sealed part cannot be opened")]
    Sealed,
}

/// The contents of an accepted record.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub sequence: u64,
    pub deadline_block: u64,
    pub endpoint: Option<SocketAddr>,
    pub encapsulation: Option<Vec<u8>>,
}

/// What a recipient's provider signs to read its records.
pub fn fetch_message(genesis: &[u8; 32], recipient_lease_id: u64, block: u64) -> Vec<u8> {
    [
        FETCH_DOMAIN,
        genesis,
        &recipient_lease_id.to_le_bytes(),
        &block.to_le_bytes(),
    ]
    .concat()
}

/// The sender a record claims, to know which direction to check it against.
pub fn claimed_sender(bytes: &[u8]) -> Option<u64> {
    if bytes.len() > MAX_RECORD_BYTES {
        return None;
    }
    wire::PeerRecord::decode(bytes)
        .ok()
        .map(|record| record.sender_lease_id)
}

/// Checks a record against what finalized state says of its direction, then
/// reads it. The sequence is the caller's to compare.
pub fn open(
    bytes: &[u8],
    direction: &Direction,
    sender_provider: &[u8; 32],
    finalized_block: u64,
    own: &PrivateKey,
) -> Result<Opened, Refusal> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(Refusal::Malformed);
    }
    let record = wire::PeerRecord::decode(bytes).map_err(|_| Refusal::Malformed)?;
    let same = record.consumer == direction.consumer
        && record.network_tag == direction.network_tag
        && record.sender_lease_id == direction.sender_lease_id
        && record.recipient_lease_id == direction.recipient_lease_id
        && record.wg_public_key == direction.sender_key
        && record.recipient_wg_public_key == direction.recipient_key;
    if !same {
        return Err(Refusal::NotThisDirection);
    }
    let (sequence, deadline_block) = (record.sequence, record.deadline_block);
    if deadline_block <= finalized_block {
        return Err(Refusal::Expired);
    }
    if deadline_block > finalized_block.saturating_add(MAX_VALIDITY_BLOCKS) {
        return Err(Refusal::TooLong);
    }
    // The signature covers the sealed bytes: anyone can seal to the
    // recipient, so the seal says nothing about who wrote it.
    let signature = Signature::from_slice(&record.signature).map_err(|_| Refusal::Signature)?;
    VerifyingKey::from_bytes(sender_provider)
        .map_err(|_| Refusal::Signature)?
        .verify_strict(
            &direction.signed(sequence, deadline_block, &record.sealed),
            &signature,
        )
        .map_err(|_| Refusal::Signature)?;
    let info = direction.header(SEAL_DOMAIN, sequence, deadline_block);
    let plaintext = hybridkem::open(own, &info, &record.sealed).map_err(|_| Refusal::Sealed)?;
    let secret =
        wire::PeerRecordSecret::decode(plaintext.as_slice()).map_err(|_| Refusal::Malformed)?;
    let port = u16::try_from(secret.port).map_err(|_| Refusal::Malformed)?;
    let ip = match secret.ip.len() {
        0 if port == 0 => None,
        4 if port != 0 => <[u8; 4]>::try_from(secret.ip).ok().map(IpAddr::from),
        16 if port != 0 => <[u8; 16]>::try_from(secret.ip).ok().map(IpAddr::from),
        _ => return Err(Refusal::Malformed),
    };
    Ok(Opened {
        sequence,
        deadline_block,
        endpoint: ip.map(|ip| SocketAddr::new(ip, port)),
        encapsulation: (!secret.psk_encapsulation.is_empty()).then_some(secret.psk_encapsulation),
    })
}

#[cfg(test)]
mod tests;
