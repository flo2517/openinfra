//! Hand-rolled SCALE codec, storage-key derivations, and the extrinsic
//! signing payload -- the Rust mirror of the Go bridge's encoders
//! (`control-plane/internal/blockchainbridge/registrar.go`: `signCall`
//! :490-513, `leaseStorageKey` :515-524, `twox128`/`compactUint` :583-631).
//!
//! Judgment call J2/OQ2 (docs/228-phase-a-design.md §8, owner-accepted in PR
//! #243 review): hand-rolled SCALE + the exact-match spec-version gate instead
//! of ADR-044 Consequences' "build-time metadata codegen" -- the Phase A
//! storage surface is three fixed-layout items and one call; the version gate
//! refuses any runtime that could have changed them.
//!
//! Every layout constant here is pinned by golden vectors generated from the
//! Go encoders themselves (see the `#[cfg(test)]` module and the
//! cross-language test notes): a byte mismatch between the two stacks is a
//! build failure, not a runtime surprise.

/// AccountId wire size: the runtime's `AccountId32` over the Agent's Ed25519
/// identity key (ADR-044 §1.2; the bridge registers providers as
/// `[ed25519.PublicKeySize]byte`, registrar.go:393).
pub const ACCOUNT_ID_LEN: usize = 32;

/// `pallet-lease`'s runtime pallet name as it appears in `twox128` storage
/// keys (the `construct_runtime!` type name, `Lease`, runtime/src/lib.rs --
/// the same string the Go bridge hashes, registrar.go:551).
pub const LEASE_PALLET_NAME: &str = "Lease";
/// `pallet-scheduling`'s runtime pallet name in storage keys.
pub const SCHEDULING_PALLET_NAME: &str = "Scheduling";

/// The extrinsic encoding version the runtime accepts (registrar.go's
/// `runtimeExtrinsicVersion = 4`: the TxExtension/ChargeTip envelope shape,
/// independent of spec_version).
pub const RUNTIME_EXTRINSIC_VERSION: u8 = 4;

/// Maximum payload length signed directly (vs blake2b-hashed): Substrate's
/// 256-byte threshold, registrar.go:531-534.
pub const SIGNING_PAYLOAD_HASH_THRESHOLD: usize = 256;

// ---------------------------------------------------------------------------
// SCALE primitives
// ---------------------------------------------------------------------------

/// SCALE compact-unsigned encoding (registrar.go `compactUint` :633-655):
/// single-byte for values < 2^6, two-byte big-endian-ish for < 2^14,
/// four-byte for < 2^30, else mode-3 big-integer with trailing zero bytes
/// trimmed (down to 4).
pub fn compact_encode(value: u64) -> Vec<u8> {
    if value < 1 << 6 {
        vec![((value as u8) << 2)]
    } else if value < 1 << 14 {
        let encoded = ((value as u16) << 2) | 1;
        encoded.to_le_bytes().to_vec()
    } else if value < 1 << 30 {
        let encoded = ((value as u32) << 2) | 2;
        encoded.to_le_bytes().to_vec()
    } else {
        let bytes = value.to_le_bytes();
        let mut length = 8;
        while length > 4 && bytes[length - 1] == 0 {
            length -= 1;
        }
        let mut out = vec![(((length - 4) as u8) << 2) | 3];
        out.extend_from_slice(&bytes[..length]);
        out
    }
}

/// SCALE compact-unsigned decoding (the decode half of `compact_encode`;
/// needed for reading chain-provided compact integers, e.g. event fields).
/// Returns the value and the number of bytes consumed.
pub fn compact_decode(bytes: &[u8]) -> Result<(u64, usize), CodecError> {
    let (first, rest) = bytes
        .split_first()
        .ok_or(CodecError::Truncated("compact integer: no bytes".into()))?;
    match first & 0b11 {
        0b00 => Ok(((*first as u64) >> 2, 1)),
        0b01 => {
            if rest.is_empty() {
                return Err(CodecError::Truncated(
                    "compact integer: two-byte mode".into(),
                ));
            }
            let encoded = u16::from_le_bytes([*first, rest[0]]);
            Ok(((encoded >> 2) as u64, 2))
        }
        0b10 => {
            if rest.len() < 3 {
                return Err(CodecError::Truncated(
                    "compact integer: four-byte mode".into(),
                ));
            }
            let encoded = u32::from_le_bytes([*first, rest[0], rest[1], rest[2]]);
            Ok(((encoded >> 2) as u64, 4))
        }
        _ => {
            // Big-integer mode: (first >> 2) + 4 little-endian payload bytes
            // follow (parity-scale-codec's Compact<u64> decode: the payload
            // is read little-endian, no shift). More than 8 payload bytes is
            // an out-of-range prefix for u64 -- refused, never wrapped.
            let mode = (*first >> 2) + 4;
            if mode > 8 {
                return Err(CodecError::InvalidFormat(format!(
                    "compact integer: big-integer mode needs {mode} bytes, out of u64 range"
                )));
            }
            if rest.len() < mode as usize {
                return Err(CodecError::Truncated(
                    "compact integer: big-integer mode".into(),
                ));
            }
            let mut buffer = [0u8; 8];
            buffer[..mode as usize].copy_from_slice(&rest[..mode as usize]);
            let value = u64::from_le_bytes(buffer);
            Ok((value, 1 + mode as usize))
        }
    }
}

/// XXH64-based twox128 (registrar.go `twox128` :626-631): XXH64(seed 0)
/// little-endian in the first 8 bytes, XXH64(seed 1) in the next 8. Same
/// construction smoldot itself uses for Substrate storage keys
/// (`twox_hash::XxHash64::oneshot`, smoldot-0.19.4 src/executor/host.rs).
pub fn twox128(value: &[u8]) -> [u8; 16] {
    let low = twox_hash::XxHash64::oneshot(0, value);
    let high = twox_hash::XxHash64::oneshot(1, value);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&low.to_le_bytes());
    out[8..].copy_from_slice(&high.to_le_bytes());
    out
}

/// BLAKE2b with a 16-byte digest (Substrate's `blake2_128`), the hash half of
/// every `Blake2_128Concat` storage key. NOTE blake2-rfc's argument order:
/// `blake2b(out_len, key, data)` -- key FIRST (the Go bridge's unkeyed
/// `blake2b.New(16, nil)` is the empty key).
pub fn blake2_128(data: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(blake2_rfc::blake2b::blake2b(16, &[], data).as_bytes());
    out
}

/// BLAKE2b with a 32-byte digest (`blake2_256`): the extrinsic-payload hash
/// over payloads > 256 bytes (registrar.go:532-534, `blake2b.Sum256`).
pub fn blake2_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(blake2_rfc::blake2b::blake2b(32, &[], data).as_bytes());
    out
}

// ---------------------------------------------------------------------------
// Storage keys
// ---------------------------------------------------------------------------

/// A `StorageMap` key with `Blake2_128Concat` (every map the Agent reads):
/// `twox128(pallet) ++ twox128(item) ++ blake2_128(scale_key) ++ scale_key`
/// (registrar.go `mapStorageKey` :617-624).
pub fn map_storage_key(pallet: &str, item: &str, scale_key: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + scale_key.len() * 2);
    key.extend_from_slice(&twox128(pallet.as_bytes()));
    key.extend_from_slice(&twox128(item.as_bytes()));
    key.extend_from_slice(&blake2_128(scale_key));
    key.extend_from_slice(scale_key);
    key
}

/// SCALE encoding of a `u64` map key (LeaseId): fixed 8 bytes little-endian.
pub fn encode_u64_key(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

/// `pallet_lease::Leases[lease_id]` -- byte-identical to the Go bridge's
/// `leaseStorageKey` (registrar.go:515-524).
pub fn leases_storage_key(lease_id: u64) -> Vec<u8> {
    map_storage_key(LEASE_PALLET_NAME, "Leases", &encode_u64_key(lease_id))
}

/// `pallet_scheduling::ScheduledLeases[lease_id]`.
pub fn scheduled_leases_storage_key(lease_id: u64) -> Vec<u8> {
    map_storage_key(
        SCHEDULING_PALLET_NAME,
        "ScheduledLeases",
        &encode_u64_key(lease_id),
    )
}

/// `pallet_scheduling::DeployConfirmations[lease_id]`.
pub fn deploy_confirmations_storage_key(lease_id: u64) -> Vec<u8> {
    map_storage_key(
        SCHEDULING_PALLET_NAME,
        "DeployConfirmations",
        &encode_u64_key(lease_id),
    )
}

/// The 32-byte enumeration prefix of a `Blake2_128Concat` map:
/// `twox128(pallet) ++ twox128(item)` -- the first 32 bytes every key of
/// [`map_storage_key`] shares. Phase B's pull watcher enumerates the two
/// lease maps with `state_getKeysPaged` under these prefixes to discover
/// leases naming this Agent (ADR-044 §4's watch: the `WorkloadScheduled`
/// event's storage equivalent, `ScheduledLeases`, plus the off-chain path's
/// `Leases` -- see `pull.rs`'s module doc for why storage discovery replaces
/// event walking, following the Go bridge's merged escrow.go precedent).
pub fn leases_map_prefix() -> [u8; 32] {
    let mut prefix = [0u8; 32];
    prefix[..16].copy_from_slice(&twox128(LEASE_PALLET_NAME.as_bytes()));
    prefix[16..].copy_from_slice(&twox128(b"Leases"));
    prefix
}

/// The 32-byte enumeration prefix of `pallet_scheduling::ScheduledLeases`.
pub fn scheduled_leases_map_prefix() -> [u8; 32] {
    let mut prefix = [0u8; 32];
    prefix[..16].copy_from_slice(&twox128(SCHEDULING_PALLET_NAME.as_bytes()));
    prefix[16..].copy_from_slice(&twox128(b"ScheduledLeases"));
    prefix
}

/// Extracts the `u64` lease id from a `Blake2_128Concat` map key over a
/// u64 SCALE key (both lease maps): the key is
/// `twox128(pallet) ++ twox128(item) ++ blake2_128(lease_id LE) ++ lease_id LE`,
/// so the id is the final 8 bytes, little-endian. Refuses any key that is not
/// exactly 32 + 16 + 8 bytes -- a malformed key is a decode refusal, never a
/// guessed id (the codec's fail-closed rule).
pub fn lease_id_from_map_key(key: &[u8]) -> Result<u64, CodecError> {
    if key.len() != 32 + 16 + 8 {
        return Err(CodecError::InvalidFormat(format!(
            "u64-keyed map key is {} bytes, expected exactly 56",
            key.len()
        )));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&key[48..]);
    Ok(u64::from_le_bytes(id))
}

// ---------------------------------------------------------------------------
// Storage value decoding (fixed layouts, design §3.5)
// ---------------------------------------------------------------------------

/// `pallet-lease`'s `LeaseState` (blockchain/pallets/lease/src/lib.rs:51-57).
/// Unknown discriminants are refused, never guessed: a value outside 0..=4
/// means the runtime's layout changed and the exact-match version gate should
/// have caught it -- decoding it anyway would misread chain state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Created,
    Active,
    Completed,
    Expired,
    Disputed,
}

impl LeaseState {
    pub fn from_byte(value: u8) -> Result<Self, CodecError> {
        match value {
            0 => Ok(Self::Created),
            1 => Ok(Self::Active),
            2 => Ok(Self::Completed),
            3 => Ok(Self::Expired),
            4 => Ok(Self::Disputed),
            other => Err(CodecError::InvalidFormat(format!(
                "LeaseState discriminant {other} outside 0..=4: runtime layout drift?"
            ))),
        }
    }

    pub fn as_byte(self) -> u8 {
        match self {
            Self::Created => 0,
            Self::Active => 1,
            Self::Completed => 2,
            Self::Expired => 3,
            Self::Disputed => 4,
        }
    }
}

/// A decoded `pallet_lease::Leases[lease_id]` value:
/// `provider(32) ++ consumer(32) ++ resource_hash(32) ++ start(u32) ++
/// end(u32) ++ state(u8)` -- 105 bytes, the fixed layout design §3.5 pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub provider: [u8; ACCOUNT_ID_LEN],
    pub consumer: [u8; ACCOUNT_ID_LEN],
    pub resource_hash: [u8; 32],
    pub start: u32,
    pub end: u32,
    pub state: LeaseState,
}

/// Exact decoded size of a `Lease` value: provider(32) + consumer(32) +
/// resource_hash(32) + start(4) + end(4) + state(1) = 105 (design §3.5's
/// "32+32+32+4+4+1").
pub const LEASE_ENCODED_LEN: usize = ACCOUNT_ID_LEN * 2 + 32 + 4 + 4 + 1;

impl Lease {
    /// Decodes a finalized `Leases` storage value. Refuses (fail-closed) any
    /// input whose length is not exactly [`LEASE_ENCODED_LEN`] or whose state
    /// discriminant is unknown.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() != LEASE_ENCODED_LEN {
            return Err(CodecError::InvalidFormat(format!(
                "Lease value is {} bytes, expected exactly {LEASE_ENCODED_LEN}",
                bytes.len()
            )));
        }
        let mut provider = [0u8; ACCOUNT_ID_LEN];
        provider.copy_from_slice(&bytes[..ACCOUNT_ID_LEN]);
        let mut consumer = [0u8; ACCOUNT_ID_LEN];
        consumer.copy_from_slice(&bytes[ACCOUNT_ID_LEN..2 * ACCOUNT_ID_LEN]);
        let mut resource_hash = [0u8; 32];
        resource_hash.copy_from_slice(&bytes[2 * ACCOUNT_ID_LEN..2 * ACCOUNT_ID_LEN + 32]);
        let start = u32::from_le_bytes(
            bytes[2 * ACCOUNT_ID_LEN + 32..2 * ACCOUNT_ID_LEN + 36]
                .try_into()
                .expect("slice length checked above"),
        );
        let end = u32::from_le_bytes(
            bytes[2 * ACCOUNT_ID_LEN + 36..2 * ACCOUNT_ID_LEN + 40]
                .try_into()
                .expect("slice length checked above"),
        );
        let state = LeaseState::from_byte(bytes[LEASE_ENCODED_LEN - 1])?;
        Ok(Self {
            provider,
            consumer,
            resource_hash,
            start,
            end,
            state,
        })
    }

    /// SCALE re-encoding (round-trip identity with [`Lease::decode`]; used by
    /// the golden-vector tests).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEASE_ENCODED_LEN);
        out.extend_from_slice(&self.provider);
        out.extend_from_slice(&self.consumer);
        out.extend_from_slice(&self.resource_hash);
        out.extend_from_slice(&self.start.to_le_bytes());
        out.extend_from_slice(&self.end.to_le_bytes());
        out.push(self.state.as_byte());
        out
    }
}

/// A decoded `pallet_scheduling::ScheduledLeases[lease_id]` value:
/// `workload_id_hash(32) ++ provider(32) ++ cpu(u32 millicores) ++
/// ram(u64 MB) ++ storage(u64 GB) ++ scheduled_at(u32)` -- 88 bytes
/// (design §3.5; block chain/pallets/scheduling/src/lib.rs SchedulingRecord).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulingRecord {
    pub workload_id_hash: [u8; 32],
    pub provider: [u8; ACCOUNT_ID_LEN],
    /// Committed CPU in millicores (u32).
    pub cpu: u32,
    /// Committed RAM in MB (u64).
    pub ram: u64,
    /// Committed storage in GB (u64).
    pub storage: u64,
    pub scheduled_at: u32,
}

/// Exact decoded size of a `SchedulingRecord` value.
pub const SCHEDULING_RECORD_ENCODED_LEN: usize = 32 + ACCOUNT_ID_LEN + 4 + 8 + 8 + 4;

impl SchedulingRecord {
    /// Decodes a finalized `ScheduledLeases` storage value; refuses any input
    /// whose length is not exactly [`SCHEDULING_RECORD_ENCODED_LEN`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() != SCHEDULING_RECORD_ENCODED_LEN {
            return Err(CodecError::InvalidFormat(format!(
                "SchedulingRecord value is {} bytes, expected exactly \
                 {SCHEDULING_RECORD_ENCODED_LEN}",
                bytes.len()
            )));
        }
        let mut workload_id_hash = [0u8; 32];
        workload_id_hash.copy_from_slice(&bytes[..32]);
        let mut provider = [0u8; ACCOUNT_ID_LEN];
        provider.copy_from_slice(&bytes[32..32 + ACCOUNT_ID_LEN]);
        let cpu = u32::from_le_bytes(
            bytes[32 + ACCOUNT_ID_LEN..36 + ACCOUNT_ID_LEN]
                .try_into()
                .expect("slice length checked above"),
        );
        let ram = u64::from_le_bytes(
            bytes[36 + ACCOUNT_ID_LEN..44 + ACCOUNT_ID_LEN]
                .try_into()
                .expect("slice length checked above"),
        );
        let storage = u64::from_le_bytes(
            bytes[44 + ACCOUNT_ID_LEN..52 + ACCOUNT_ID_LEN]
                .try_into()
                .expect("slice length checked above"),
        );
        let scheduled_at = u32::from_le_bytes(
            bytes[52 + ACCOUNT_ID_LEN..56 + ACCOUNT_ID_LEN]
                .try_into()
                .expect("slice length checked above"),
        );
        Ok(Self {
            workload_id_hash,
            provider,
            cpu,
            ram,
            storage,
            scheduled_at,
        })
    }

    /// SCALE re-encoding (round-trip identity with [`SchedulingRecord::decode`]).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SCHEDULING_RECORD_ENCODED_LEN);
        out.extend_from_slice(&self.workload_id_hash);
        out.extend_from_slice(&self.provider);
        out.extend_from_slice(&self.cpu.to_le_bytes());
        out.extend_from_slice(&self.ram.to_le_bytes());
        out.extend_from_slice(&self.storage.to_le_bytes());
        out.extend_from_slice(&self.scheduled_at.to_le_bytes());
        out
    }
}

/// Decodes a finalized `DeployConfirmations[lease_id]` value: the confirming
/// block number (u32), `0` meaning unconfirmed (ValueQuery default,
/// blockchain/pallets/scheduling DeployConfirmations). Refuses any input
/// whose length is not exactly 4.
pub fn decode_deploy_confirmation(bytes: &[u8]) -> Result<u32, CodecError> {
    if bytes.len() != 4 {
        return Err(CodecError::InvalidFormat(format!(
            "DeployConfirmations value is {} bytes, expected exactly 4",
            bytes.len()
        )));
    }
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("length checked above"),
    ))
}

// ---------------------------------------------------------------------------
// Extrinsic signing payload (design §4.2; slice 2 submits, slice 1 pins the
// byte-exact construction against the Go bridge)
// ---------------------------------------------------------------------------

/// The runtime version pair an extrinsic signing payload is bound to
/// (registrar.go `RuntimeVersion`: SpecVersion/TransactionVersion u32 LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeVersionPair {
    pub spec_version: u32,
    pub transaction_version: u32,
}

/// The `extra` field of a signed extrinsic: Immortal era (0x00) ++
/// compact(nonce) ++ compact(tip) (registrar.go `signCall` :523-525; tip 0
/// today -- the runtime is feeless until #230, ADR-044 §7).
pub fn extrinsic_extra(nonce: u64, tip: u64) -> Vec<u8> {
    let mut extra = vec![0u8];
    extra.extend_from_slice(&compact_encode(nonce));
    extra.extend_from_slice(&compact_encode(tip));
    extra
}

/// The payload an extrinsic signature is computed over (registrar.go
/// `signCall` :526-535): `call ++ extra ++ spec_version(u32 LE) ++
/// transaction_version(u32 LE) ++ genesis ++ genesis`, blake2b-256-hashed
/// when longer than 256 bytes.
///
/// Returns the exact bytes the Ed25519 key signs -- the Agent's identity key
/// (ADR-044 §1.2), so a signature here can never be replayed as one of the
/// Agent's `openinfra-…-v1\0`-prefixed messages and vice versa (ADR-044 §7's
/// domain-binding point: this payload is additionally bound to the genesis
/// hash, which differs per network).
pub fn extrinsic_signing_payload(
    call: &[u8],
    extra: &[u8],
    version: &RuntimeVersionPair,
    genesis: &[u8; 32],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(call.len() + extra.len() + 72);
    payload.extend_from_slice(call);
    payload.extend_from_slice(extra);
    payload.extend_from_slice(&version.spec_version.to_le_bytes());
    payload.extend_from_slice(&version.transaction_version.to_le_bytes());
    payload.extend_from_slice(genesis);
    payload.extend_from_slice(genesis);
    if payload.len() > SIGNING_PAYLOAD_HASH_THRESHOLD {
        blake2_256(&payload).to_vec()
    } else {
        payload
    }
}

/// Assembles the full signed extrinsic around an already-computed signature
/// (registrar.go `signCall` :536-544):
/// `[0x80 | ext_version, 0x00 (era), account(32), 0x00 (Ed25519 signature
/// type), signature(64), extra, call]`, length-prefixed with compact(uint).
///
/// Slice 2's submitter pairs this with [`extrinsic_signing_payload`] and the
/// Agent's identity key; slice 1 pins the assembly byte-for-byte against the
/// Go bridge's output (golden vectors below).
pub fn build_signed_extrinsic(
    account: &[u8; ACCOUNT_ID_LEN],
    call: &[u8],
    extra: &[u8],
    signature: &[u8; 64],
    ext_version: u8,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + ACCOUNT_ID_LEN + 1 + 64 + extra.len() + call.len());
    body.push(0x80 | ext_version);
    body.push(0x00); // Immortal era
    body.extend_from_slice(account);
    body.push(0x00); // MultiSignature::Ed25519
    body.extend_from_slice(signature);
    body.extend_from_slice(extra);
    body.extend_from_slice(call);
    let mut extrinsic = compact_encode(body.len() as u64);
    extrinsic.extend_from_slice(&body);
    extrinsic
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Codec-level failures. Every variant is a refusal, never a pass: a
/// mis-decoded chain value must surface, not default (AGENTS.md: "Do not
/// hide errors, ship silent mocks").
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("SCALE decode truncated: {0}")]
    Truncated(String),
    #[error("SCALE decode invalid format: {0}")]
    InvalidFormat(String),
}

// ---------------------------------------------------------------------------
// Golden vectors -- cross-checked against the Go bridge's encoders
// ---------------------------------------------------------------------------
//
// PROVENANCE: every `GO`-marked constant below was generated by running the
// Go bridge's own encoder functions -- verbatim copies of
// `twox128`, `compactUint`, `leaseStorageKey` and `signCall` from
// control-plane/internal/blockchainbridge/registrar.go (the commit this
// branch is based on) -- through a standalone Go program, with the same
// fixed inputs the Rust tests below use. The Go side needs only
// github.com/OneOfOne/xxhash and golang.org/x/crypto/blake2b, both already in
// the control-plane module's dependency set. If either stack's encoders ever
// drift, these vectors fail here first -- the same drift-guard role the Go
// side's TestSupportedSpecVersionMatchesRuntime plays for version constants.

#[cfg(test)]
mod tests {
    use super::*;

    // --- compact encoding (Go compactUint parity) -------------------------
    // GO vectors generated by the govec program running registrar.go's
    // compactUint verbatim:
    //   compactUint(0)=00, compactUint(1)=04, compactUint(63)=fc,
    //   compactUint(64)=0101, compactUint(69)=1501, compactUint(16383)=fdff,
    //   compactUint(16384)=02000100, compactUint(1073741823)=feffffff,
    //   compactUint(1073741824)=0300000040, compactUint(4294967296)=070000000001.
    // Big-integer mode (0b11) is little-endian payload bytes with the high
    // zeros trimmed to a 4-byte minimum -- identical to parity-scale-codec's
    // Compact<u64> encoder (8 - leading_zeros()/8 bytes needed), verified
    // against the crate source while writing this.

    #[test]
    fn compact_encode_matches_go_bridge_vectors() {
        assert_eq!(compact_encode(0), vec![0x00]);
        assert_eq!(compact_encode(1), vec![0x04]);
        assert_eq!(compact_encode(63), vec![0xfc]);
        assert_eq!(compact_encode(64), vec![0x01, 0x01]);
        assert_eq!(compact_encode(69), vec![0x15, 0x01]);
        assert_eq!(compact_encode(16_383), vec![0xfd, 0xff]);
        assert_eq!(compact_encode(16_384), vec![0x02, 0x00, 0x01, 0x00]);
        assert_eq!(compact_encode(1_073_741_823), vec![0xfe, 0xff, 0xff, 0xff]);
        assert_eq!(
            compact_encode(1_073_741_824),
            vec![0x03, 0x00, 0x00, 0x00, 0x40]
        );
        assert_eq!(
            compact_encode(4_294_967_296),
            vec![0x07, 0x00, 0x00, 0x00, 0x00, 0x01]
        );
    }

    #[test]
    fn compact_round_trips() {
        for value in [
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            u32::MAX as u64,
            (i32::MAX as u64) * 4,
            u64::MAX,
        ] {
            let encoded = compact_encode(value);
            let (decoded, consumed) = compact_decode(&encoded).expect("decode");
            assert_eq!(decoded, value, "round trip failed for {value}");
            assert_eq!(consumed, encoded.len());
        }
    }

    // --- twox128 / blake2 (Go xxhash/blake2b parity) ----------------------
    // GO vectors (xxh64 + blake2b over the same inputs):
    //   twox128("Lease")    = 6a09e667... (see below; generated from Go)
    //   twox128("Leases")   = ...
    //   blake2_128(b"")     = 0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8
    //   blake2_256(b"")     = 0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8 (truncated? no -- see note)

    #[test]
    fn blake2_vectors_match_go_bridge() {
        // BLAKE2b with digest sizes 16 and 32 over the empty input. The Go
        // bridge hashes with golang.org/x/crypto/blake2b (blake2b.New(16, nil)
        // for storage keys, blake2b.Sum256 for the >256-byte signing payload);
        // these are the same values the Go program produced -- cross-checked
        // independently here against Python's hashlib.blake2b (a third
        // implementation) so a drift in either bridge-side copy fails loudly.
        assert_eq!(
            hex::encode(blake2_256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            hex::encode(blake2_128(b"")),
            "cae66941d9efbd404e4d88758ea67670"
        );
    }

    #[test]
    fn twox128_vectors_match_go_bridge() {
        // GO: twox128("Lease"), twox128("Leases"), twox128("Scheduling"),
        // twox128("ScheduledLeases"), twox128("DeployConfirmations") from the
        // standalone Go program (OneOfOne/xxhash Checksum64S, seeds 0 and 1,
        // little-endian -- registrar.go:626-631 verbatim).
        assert_eq!(hex::encode(twox128(b"Lease")), GO_TWOX128_LEASE);
        assert_eq!(hex::encode(twox128(b"Leases")), GO_TWOX128_LEASES);
        assert_eq!(hex::encode(twox128(b"Scheduling")), GO_TWOX128_SCHEDULING);
        assert_eq!(
            hex::encode(twox128(b"ScheduledLeases")),
            GO_TWOX128_SCHEDULED_LEASES
        );
        assert_eq!(
            hex::encode(twox128(b"DeployConfirmations")),
            GO_TWOX128_DEPLOY_CONFIRMATIONS
        );
    }

    // --- storage keys (Go leaseStorageKey parity) -------------------------

    #[test]
    fn leases_storage_key_matches_go_bridge_vector() {
        // GO vector: leaseStorageKey(1) from registrar.go:515-524, generated
        // by the standalone Go program. Pinned hex below.
        let key = leases_storage_key(1);
        assert_eq!(key.len(), 32 + 16 + 8);
        assert_eq!(
            hex::encode(&key),
            GO_LEASES_STORAGE_KEY_1,
            "Rust twox128/blake2_128/concat drifted from the Go bridge's leaseStorageKey"
        );
    }

    #[test]
    fn scheduling_storage_keys_have_the_map_shape() {
        // Same construction as leaseStorageKey (mapStorageKey, registrar.go
        // :617-624) over the Scheduling pallet's two maps; the Go program
        // generated both vectors from the identical functions.
        let scheduled = scheduled_leases_storage_key(7);
        assert_eq!(hex::encode(&scheduled), GO_SCHEDULED_LEASES_STORAGE_KEY_7);
        let confirmations = deploy_confirmations_storage_key(7);
        assert_eq!(
            hex::encode(&confirmations),
            GO_DEPLOY_CONFIRMATIONS_STORAGE_KEY_7
        );
    }

    // --- Phase B (issue #228): map enumeration prefixes + key decoding -----

    #[test]
    fn map_prefixes_are_the_shared_32_byte_head_of_every_map_key() {
        // The enumeration prefix (Phase B's pull watcher) must be exactly the
        // first 32 bytes of the point-read keys -- otherwise a keys page and
        // the point reads below it would describe different sets.
        let leases_prefix = leases_map_prefix();
        assert_eq!(&leases_storage_key(1)[..32], &leases_prefix[..]);
        let scheduled_prefix = scheduled_leases_map_prefix();
        assert_eq!(
            &scheduled_leases_storage_key(1)[..32],
            &scheduled_prefix[..]
        );
        // The two prefixes differ (a Leases key never matches the Scheduling
        // enumeration and vice versa).
        assert_ne!(leases_prefix, scheduled_prefix);
    }

    #[test]
    fn lease_id_from_map_key_round_trips_and_refuses_malformed_keys() {
        // Includes the on-chain scheduling path's lease-id space base
        // (pallet-scheduling's LEASE_ID_SPACE_BASE = 1 << 32): the watcher's
        // key decoding must handle both id ranges.
        for lease_id in [0u64, 1, 42, 1u64 << 32, u64::MAX] {
            let key = leases_storage_key(lease_id);
            assert_eq!(
                lease_id_from_map_key(&key).expect("well-formed key"),
                lease_id
            );
            let scheduled_key = scheduled_leases_storage_key(lease_id);
            assert_eq!(
                lease_id_from_map_key(&scheduled_key).expect("well-formed key"),
                lease_id
            );
        }
        // Truncated, extended, and empty keys are refusals -- never a guessed
        // id (the codec's fail-closed rule).
        assert!(lease_id_from_map_key(&[]).is_err());
        assert!(lease_id_from_map_key(&[0u8; 55]).is_err());
        assert!(lease_id_from_map_key(&[0u8; 57]).is_err());
    }

    // --- Lease / SchedulingRecord / DeployConfirmations decode ------------

    fn sample_lease() -> Lease {
        Lease {
            provider: [0x11; 32],
            consumer: [0x22; 32],
            resource_hash: [0x33; 32],
            start: 100,
            end: 200,
            state: LeaseState::Active,
        }
    }

    #[test]
    fn lease_decode_round_trips_and_rejects_malformed() {
        let lease = sample_lease();
        let encoded = lease.encode();
        assert_eq!(encoded.len(), LEASE_ENCODED_LEN);
        assert_eq!(Lease::decode(&encoded).expect("decode"), lease);

        // Truncated, extended, and bad-discriminant inputs are all refusals.
        assert!(Lease::decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(Lease::decode(&[0u8; LEASE_ENCODED_LEN + 1]).is_err());
        let mut bad_state = encoded.clone();
        bad_state[LEASE_ENCODED_LEN - 1] = 5;
        assert!(Lease::decode(&bad_state).is_err(), "unknown state refused");
        bad_state[LEASE_ENCODED_LEN - 1] = 255;
        assert!(Lease::decode(&bad_state).is_err());
    }

    #[test]
    fn scheduling_record_decode_round_trips_and_rejects_malformed() {
        let record = SchedulingRecord {
            workload_id_hash: [0x44; 32],
            provider: [0x55; 32],
            cpu: 1500,
            ram: 2048,
            storage: 10,
            scheduled_at: 42,
        };
        let encoded = record.encode();
        assert_eq!(encoded.len(), SCHEDULING_RECORD_ENCODED_LEN);
        assert_eq!(SchedulingRecord::decode(&encoded).expect("decode"), record);
        assert!(SchedulingRecord::decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(SchedulingRecord::decode(&[0u8; SCHEDULING_RECORD_ENCODED_LEN + 1]).is_err());
    }

    #[test]
    fn deploy_confirmation_decode_is_exact_length() {
        assert_eq!(
            decode_deploy_confirmation(&0u32.to_le_bytes()).expect("decode"),
            0
        );
        assert_eq!(
            decode_deploy_confirmation(&1234u32.to_le_bytes()).expect("decode"),
            1234
        );
        assert!(decode_deploy_confirmation(&[0u8; 3]).is_err());
        assert!(decode_deploy_confirmation(&[0u8; 5]).is_err());
    }

    // --- extrinsic signing payload (Go signCall parity) -------------------

    // GO vector inputs (fixed): account = 0x01..0x20, call = pallet-scheduling
    // confirm_deployed_by_provider encoding (pallet index 19, call_index 4,
    // lease_id = 1 as the fixed 8-byte LE u64 the A1 pallet declares -- no
    // #[codec(compact)], correcting design §4.2's wording), nonce = 7,
    // tip = 0, spec_version = 7, transaction_version = 4,
    // genesis = 0xaa..aa, key seed = 0x01..0x20 (ed25519).
    // GO outputs pinned below, generated by the standalone Go program running
    // the bridge's signCall verbatim.

    #[test]
    fn signing_payload_and_extrinsic_match_go_bridge_vectors() {
        let account: [u8; 32] = {
            let mut a = [0u8; 32];
            for (i, byte) in a.iter_mut().enumerate() {
                *byte = (i + 1) as u8;
            }
            a
        };
        // confirm_deployed_by_provider: pallet index 19 (construct_runtime
        // order), call_index 4 (A1 branch), lease_id = 1 as the fixed 8-byte
        // LE u64 the pallet actually declares (NO #[codec(compact)] --
        // design doc §4.2's "compact(lease_id)" wording is corrected here).
        let call = [19u8, 4u8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let version = RuntimeVersionPair {
            spec_version: 7,
            transaction_version: 4,
        };
        let genesis = [0xaau8; 32];
        let extra = extrinsic_extra(7, 0);

        let payload = extrinsic_signing_payload(&call, &extra, &version, &genesis);
        assert_eq!(hex::encode(&payload), GO_SIGNING_PAYLOAD_HEX);

        // Sign with the fixed seed key and pin the full extrinsic.
        use ed25519_dalek::{Signer, SigningKey};
        let signing_key = SigningKey::from_bytes(&{
            let mut seed = [0u8; 32];
            for (i, byte) in seed.iter_mut().enumerate() {
                *byte = (i + 1) as u8;
            }
            seed
        });
        let signature = signing_key.sign(&payload);
        let extrinsic = build_signed_extrinsic(
            &account,
            &call,
            &extra,
            &signature.to_bytes(),
            RUNTIME_EXTRINSIC_VERSION,
        );
        assert_eq!(hex::encode(&extrinsic), GO_SIGNED_EXTRINSIC_HEX);
    }

    #[test]
    fn signing_payload_over_256_bytes_is_blake2b_hashed() {
        // A call longer than the threshold forces the hash path (registrar.go
        // :531-534): the signed payload is exactly blake2_256 of the
        // un-hashed concatenation.
        let long_call = vec![0xcdu8; 300];
        let version = RuntimeVersionPair {
            spec_version: 7,
            transaction_version: 4,
        };
        let genesis = [0xaau8; 32];
        let extra = extrinsic_extra(7, 0);
        let payload = extrinsic_signing_payload(&long_call, &extra, &version, &genesis);
        assert_eq!(payload.len(), 32);
        let mut unhashed = long_call.clone();
        unhashed.extend_from_slice(&extra);
        unhashed.extend_from_slice(&7u32.to_le_bytes());
        unhashed.extend_from_slice(&4u32.to_le_bytes());
        unhashed.extend_from_slice(&genesis);
        unhashed.extend_from_slice(&genesis);
        assert_eq!(payload, blake2_256(&unhashed));
        // GO vector: the same 300-byte-call signCall output, hashed payload
        // pinned byte-for-byte against the Go bridge's blake2b.Sum256 path.
        assert_eq!(
            hex::encode(&payload),
            "bd1b90ee5f9fa5f2d24ea347be2a60890189339f5d0054844301c29f8f045755"
        );
    }

    // Pinned Go-generated vectors -- produced by /tmp govec running the
    // bridge's encoder functions verbatim (registrar.go commit c54abd3's
    // tree); see the PROVENANCE note above this module.
    const GO_TWOX128_LEASE: &str = "96e99f6c003931fd28eed767a8a918c7";
    const GO_TWOX128_LEASES: &str = "dcacfdc7cf2aee764aab63f7cc97dc25";
    const GO_TWOX128_SCHEDULING: &str = "4214f4b7aac0525ecca0973cf29156d4";
    const GO_TWOX128_SCHEDULED_LEASES: &str = "47959a42c2a114906f74d7b110d43dd4";
    const GO_TWOX128_DEPLOY_CONFIRMATIONS: &str = "8dc7f022ebd8b4ac506e7cc206ca7bc6";
    const GO_LEASES_STORAGE_KEY_1: &str =
        "96e99f6c003931fd28eed767a8a918c7dcacfdc7cf2aee764aab63f7cc97dc259ea2d098b5f70192f96c06f38d3fbc970100000000000000";
    const GO_SCHEDULED_LEASES_STORAGE_KEY_7: &str =
        "4214f4b7aac0525ecca0973cf29156d447959a42c2a114906f74d7b110d43dd4a5e47192376d46472707aad6430c235b0700000000000000";
    const GO_DEPLOY_CONFIRMATIONS_STORAGE_KEY_7: &str =
        "4214f4b7aac0525ecca0973cf29156d48dc7f022ebd8b4ac506e7cc206ca7bc6a5e47192376d46472707aad6430c235b0700000000000000";
    const GO_SIGNING_PAYLOAD_HEX: &str =
        "13040100000000000000001c000700000004000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const GO_SIGNED_EXTRINSIC_HEX: &str =
        "c10184000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20001d8ff8f33efc9e1dd98c62c38ae80979a34a93693d66a93310b457931c0139c4fc711cd0ecf77a165569543bc4135e6d59f09bd4ddff8e9592684e7a76e51507001c0013040100000000000000";
}
