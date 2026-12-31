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
/// `runtimeExtrinsicVersion = 4`: the TxExtension/ChargeTransactionPayment
/// envelope shape -- ADR-046 §1 kept ChargeTip's wire format (one trailing
/// Compact<Balance> tip, Balance = u64), so the extrinsic FORMAT version
/// did not move; the extension's identity did, which is the
/// transaction_version's signal, not this constant's).
pub const RUNTIME_EXTRINSIC_VERSION: u8 = 4;

/// The mortal era's validity window in blocks (ADR-046/#230, the #277
/// review note's example): an era anchored at block H is valid for
/// inclusion at [H, H+64) and dead afterwards. The runtime REFUSES
/// Immortal eras outright (its CheckMortalEra extension), so every
/// extrinsic the Agent signs carries one of these.
pub const MORTAL_ERA_PERIOD: u64 = 64;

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

/// `pallet_scheduling::ScheduledGpus[lease_id]` (ADR-054): one `u8`.
pub fn scheduled_gpus_storage_key(lease_id: u64) -> Vec<u8> {
    map_storage_key(
        SCHEDULING_PALLET_NAME,
        "ScheduledGpus",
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

/// `pallet_scheduling`'s `LEASE_ID_SPACE_BASE`: the chain numbers the leases it
/// places from here on, one by one. A lease created without it has a lower number.
pub const LEASE_ID_SPACE_BASE: u64 = 1 << 32;

/// `pallet_scheduling::NextLeaseId`: the number after the last placed lease, 0
/// before the first one. A StorageValue, so the key has no map tail.
pub fn next_lease_id_storage_key() -> Vec<u8> {
    [
        twox128(SCHEDULING_PALLET_NAME.as_bytes()),
        twox128(b"NextLeaseId"),
    ]
    .concat()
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
// ADR-045 slice 2 (issue #229): delivery locators, the provider encryption
// key, the chain clock, and the v2 spec commitment
// ---------------------------------------------------------------------------

/// `pallet-provider-registry`'s runtime pallet name in storage keys (the
/// `construct_runtime!` type name, runtime/src/lib.rs -- index 10).
pub const PROVIDER_REGISTRY_PALLET_NAME: &str = "ProviderRegistry";

/// `pallet-provider-registry`'s runtime pallet index (construct_runtime
/// order, runtime/src/lib.rs): the `set_encryption_key` call
/// (call_index 6, #291) is encoded against it.
pub const PROVIDER_REGISTRY_PALLET_INDEX: u8 = 10;

/// ADR-045 §3's provider encryption key size: the X-Wing encapsulation key
/// (1216 bytes = ML-KEM-768 ek ‖ X25519 pk), the format
/// pallet-provider-registry's `set_encryption_key` stores (#291) and
/// [`crate::hybridkem::PUBLIC_KEY_LEN`] pins.
pub const ENCRYPTION_KEY_LEN: usize = 1216;

/// ADR-045 §4's delivery locator size: each of the lease's at most two
/// mailbox locators is a fixed 128-byte array (ASCII content, zero-padded --
/// the bound `schedule_workload`'s `delivery` argument carries).
pub const LOCATOR_LEN: usize = 128;

/// ADR-045 §4's bound on the locators per lease.
pub const MAX_DELIVERY_LOCATORS: usize = 2;

/// ADR-045 §2's spec-commitment domain (the formula #291 merged as
/// control-plane's `blockchainbridge.CanonicalSpecHashV2`):
/// `sha256("openinfra-spec-v2\0" || spec_bytes)`, where `spec_bytes` is the
/// exact encoded WorkloadSpec the tenant produced. The NUL is part of the
/// domain. A v1 hash can never verify as v2, or the reverse (the domain
/// prefixes differ).
pub const SPEC_HASH_DOMAIN_V2: &[u8] = b"openinfra-spec-v2\0";

/// ADR-045 Amendment 6: a spec carrying a must-understand field (17, 18 or 19) commits
/// with the v3 domain. An Agent that only knows v2 computes a different hash and refuses
/// the spec, rather than running it without the block.
pub const SPEC_HASH_DOMAIN_V3: &[u8] = b"openinfra-spec-v3\0";

/// The salt prefix of the pinned spec serialization (`salt(32) ‖ proto`). Shared by the
/// commitment, the admission and the decode: one length, fixed in the public functions.
pub const SPEC_SALT_BYTES: usize = 32;

/// `pallet_timestamp`'s runtime pallet name in storage keys (the chain's own
/// clock -- the pull path's lease_end wall-clock anchor, delivery.rs).
pub const TIMESTAMP_PALLET_NAME: &str = "Timestamp";

/// `pallet_scheduling::DeliveryLocators[lease_id]` -- ADR-045 §4's bounded
/// `delivery` argument's storage: written by `schedule_workload` (#296,
/// merged), read by the pull watcher's delivery polling, removed when the
/// workload ends (the #252 hook's terminal arms AND abandon_unstarted_lease).
///
/// ON-CHAIN CONTRACT (merged with #296; the reviewer reconciled this
/// decoder against the real pallet shape -- identical): the value is the
/// SCALE encoding of `BoundedDelivery = BoundedVec<[u8; 128], ConstU32<2>>`
/// -- a compact count (0..=2) followed by that many fixed 128-byte
/// locators. A lease whose `schedule_workload` carried no locators has NO
/// entry (absent = none; the pallet never writes an empty entry); an entry
/// that exists always decodes to 0..=2 locators.
pub fn delivery_locators_storage_key(lease_id: u64) -> Vec<u8> {
    map_storage_key(
        SCHEDULING_PALLET_NAME,
        "DeliveryLocators",
        &encode_u64_key(lease_id),
    )
}

/// The 32-byte enumeration prefix of `pallet_scheduling::DeliveryLocators`
/// (the same construction as the other two maps' prefixes).
pub fn delivery_locators_map_prefix() -> [u8; 32] {
    let mut prefix = [0u8; 32];
    prefix[..16].copy_from_slice(&twox128(SCHEDULING_PALLET_NAME.as_bytes()));
    prefix[16..].copy_from_slice(&twox128(b"DeliveryLocators"));
    prefix
}

/// Decodes a finalized `DeliveryLocators[lease_id]` value: compact count
/// (refused above [`MAX_DELIVERY_LOCATORS`]) followed by that many fixed
/// [`LOCATOR_LEN`]-byte locators. Truncation, trailing bytes, or an
/// out-of-bound count are refusals, never guessed locators (the codec's
/// fail-closed rule). A locator is returned verbatim (the zero padding is
/// the writer's; the consumer trims at the trailing NUL -- delivery.rs).
pub fn decode_delivery_locators(bytes: &[u8]) -> Result<Vec<Vec<u8>>, CodecError> {
    let (count, consumed) = compact_decode(bytes)?;
    if count > MAX_DELIVERY_LOCATORS as u64 {
        return Err(CodecError::InvalidFormat(format!(
            "DeliveryLocators carries {count} locators, above the bound of {MAX_DELIVERY_LOCATORS}"
        )));
    }
    let count = count as usize;
    let expected = consumed + count * LOCATOR_LEN;
    if bytes.len() != expected {
        return Err(CodecError::InvalidFormat(format!(
            "DeliveryLocators value is {} bytes, expected exactly {expected} \
             (compact count {count} + {count} × {LOCATOR_LEN}-byte locators)",
            bytes.len()
        )));
    }
    let mut locators = Vec::with_capacity(count);
    for index in 0..count {
        let start = consumed + index * LOCATOR_LEN;
        locators.push(bytes[start..start + LOCATOR_LEN].to_vec());
    }
    Ok(locators)
}

/// `pallet_provider_registry::EncryptionKeys[account]` -- ADR-045 §3's
/// dedicated provider encryption key (#291): the tenant client reads it to
/// seal the spec envelope; absence IS the "no key" state (the provider is
/// then not eligible for v2 workloads).
pub fn encryption_keys_storage_key(account: &[u8; ACCOUNT_ID_LEN]) -> Vec<u8> {
    map_storage_key(PROVIDER_REGISTRY_PALLET_NAME, "EncryptionKeys", account)
}

/// Decodes a finalized `EncryptionKeys[account]` value: exactly
/// [`ENCRYPTION_KEY_LEN`] bytes (the fixed-size array #291 stores; the
/// pallet's doc: "the SCALE wire format is IDENTICAL to an inline array" --
/// no length prefix).
pub fn decode_encryption_key(bytes: &[u8]) -> Result<[u8; ENCRYPTION_KEY_LEN], CodecError> {
    if bytes.len() != ENCRYPTION_KEY_LEN {
        return Err(CodecError::InvalidFormat(format!(
            "EncryptionKeys value is {} bytes, expected exactly {ENCRYPTION_KEY_LEN}",
            bytes.len()
        )));
    }
    let mut key = [0u8; ENCRYPTION_KEY_LEN];
    key.copy_from_slice(bytes);
    Ok(key)
}

/// `frame_system`-side chain clock: `pallet_timestamp::Now[()]` -- the
/// storage key of the pallet's single `Now` ValueQuery (fixed 32-byte
/// prefix, no map tail). The pull path's lease_end wall-clock anchor
/// (delivery.rs): a finalized on-chain fact, never the Agent's local clock.
pub fn timestamp_now_storage_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(TIMESTAMP_PALLET_NAME.as_bytes()));
    key.extend_from_slice(&twox128(b"Now"));
    key
}

/// Decodes a finalized `Timestamp::Now` value: the u64 little-endian
/// milliseconds-since-unix the pallet stores.
pub fn decode_timestamp_now(bytes: &[u8]) -> Result<u64, CodecError> {
    if bytes.len() != 8 {
        return Err(CodecError::InvalidFormat(format!(
            "Timestamp::Now value is {} bytes, expected exactly 8",
            bytes.len()
        )));
    }
    Ok(u64::from_le_bytes(
        bytes.try_into().expect("length checked above"),
    ))
}

/// Pallet name of `pallet_network_validator`, as the runtime names it.
pub const NETWORK_VALIDATOR_PALLET_NAME: &str = "NetworkValidator";

/// The runtime's `MaxNetworkValidators` bound on the active set.
pub const MAX_ACTIVE_VALIDATORS: u64 = 256;

/// `pallet_network_validator::ActiveValidatorSet`: a StorageValue, so the key
/// has no map tail. It is the enumerable set of Active validators, kept in
/// step with `Validators` on every status transition.
pub fn active_validator_set_storage_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&twox128(NETWORK_VALIDATOR_PALLET_NAME.as_bytes()));
    key.extend_from_slice(&twox128(b"ActiveValidatorSet"));
    key
}

/// Decodes a finalized `ActiveValidatorSet`: a compact count, then that many
/// account keys (the validators' Ed25519 public keys). The value must have
/// exactly this shape; anything else is an error, never a partial set.
pub fn decode_active_validator_set(bytes: &[u8]) -> Result<Vec<[u8; ACCOUNT_ID_LEN]>, CodecError> {
    let (count, consumed) = compact_decode(bytes)?;
    if count > MAX_ACTIVE_VALIDATORS {
        return Err(CodecError::InvalidFormat(format!(
            "ActiveValidatorSet carries {count} validators, above the bound of {MAX_ACTIVE_VALIDATORS}"
        )));
    }
    let count = count as usize;
    let expected = consumed + count * ACCOUNT_ID_LEN;
    if bytes.len() != expected {
        return Err(CodecError::InvalidFormat(format!(
            "ActiveValidatorSet value is {} bytes, expected exactly {expected} \
             (compact count {count} + {count} x {ACCOUNT_ID_LEN}-byte accounts)",
            bytes.len()
        )));
    }
    let mut set = Vec::with_capacity(count);
    for index in 0..count {
        let start = consumed + index * ACCOUNT_ID_LEN;
        let mut key = [0u8; ACCOUNT_ID_LEN];
        key.copy_from_slice(&bytes[start..start + ACCOUNT_ID_LEN]);
        set.push(key);
    }
    Ok(set)
}

#[cfg(test)]
mod active_validator_set_tests {
    use super::*;

    #[test]
    fn key_is_the_pallet_and_item_prefixes_with_no_map_tail() {
        let key = active_validator_set_storage_key();
        let mut expected = Vec::new();
        expected.extend_from_slice(&twox128(b"NetworkValidator"));
        expected.extend_from_slice(&twox128(b"ActiveValidatorSet"));
        assert_eq!(key, expected);
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn empty_set_decodes_to_no_validators() {
        assert_eq!(
            decode_active_validator_set(&compact_encode(0)).unwrap(),
            Vec::<[u8; ACCOUNT_ID_LEN]>::new()
        );
    }

    #[test]
    fn two_accounts_decode_in_order() {
        let (a, b) = ([0x11u8; ACCOUNT_ID_LEN], [0x22u8; ACCOUNT_ID_LEN]);
        let mut value = compact_encode(2);
        value.extend_from_slice(&a);
        value.extend_from_slice(&b);
        assert_eq!(decode_active_validator_set(&value).unwrap(), vec![a, b]);
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut value = compact_encode(1);
        value.extend_from_slice(&[0x33u8; ACCOUNT_ID_LEN]);
        value.push(0);
        assert!(decode_active_validator_set(&value).is_err());
    }

    #[test]
    fn a_truncated_account_is_refused() {
        let mut value = compact_encode(1);
        value.extend_from_slice(&[0x33u8; ACCOUNT_ID_LEN - 1]);
        assert!(decode_active_validator_set(&value).is_err());
    }

    #[test]
    fn a_count_above_the_runtime_bound_is_refused() {
        let value = compact_encode(MAX_ACTIVE_VALIDATORS + 1);
        assert!(decode_active_validator_set(&value).is_err());
    }
}

/// ADR-045 §2's spec commitment, the Agent's verification side:
/// `sha256("openinfra-spec-v2\0" || spec_bytes)` over the EXACT encoded
/// WorkloadSpec bytes the tenant produced (the formula #291 merged as
/// control-plane's `blockchainbridge.CanonicalSpecHashV2`; the cross-language
/// vectors in testdata/spec-hash-v2.json pin both sides). The pull path
/// recomputes it over the opened envelope's plaintext and compares with the
/// finalized lease's `resource_hash` -- a mismatch is a named refusal
/// (delivery.rs), never a deploy.
/// v2 formula only, kept for the v2 vectors. It is NOT the pinned commitment: use
/// [`spec_commitment`], which chooses the domain from the spec's own fields.
pub fn spec_hash_v2(spec_bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(SPEC_HASH_DOMAIN_V2);
    hasher.update(spec_bytes);
    hasher.finalize().into()
}

/// Fields whose absence from an old Agent would silently drop a block (ADR-045 Amendment 6):
/// 17 (image layers), 18 (serverless function block), 19 (database block).
pub const MUST_UNDERSTAND_FIELDS: &[u32] = &[14, 17, 18, 19, 20];

/// The commitment of a spec (ADR-045 Amendment 6). The domain is chosen from the spec's own
/// top-level fields: v3 when any must-understand field is present, v2 otherwise. Only the
/// chosen domain is computed; a caller never picks one. The pinned spec is `salt ‖ proto`;
/// the scan starts after the fixed `SPEC_SALT_BYTES`, so no caller can move it. Bytes that
/// do not scan are an error, never a v2 hash.
pub fn spec_commitment(spec_bytes: &[u8]) -> Result<[u8; 32], String> {
    commitment_at(spec_bytes, SPEC_SALT_BYTES)
}

/// The commitment of a bare proto payload (no salt), for tests of the scan itself.
#[cfg(test)]
pub fn bare_payload_commitment(payload: &[u8]) -> Result<[u8; 32], String> {
    commitment_at(payload, 0)
}

fn commitment_at(spec_bytes: &[u8], payload_offset: usize) -> Result<[u8; 32], String> {
    use sha2::{Digest, Sha256};
    let payload = spec_bytes
        .get(payload_offset..)
        .ok_or("the spec is shorter than its salt prefix")?;
    let fields = top_level_fields(payload)?;
    let domain = if needs_v3(&fields) {
        SPEC_HASH_DOMAIN_V3
    } else {
        SPEC_HASH_DOMAIN_V2
    };
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(spec_bytes);
    Ok(hasher.finalize().into())
}

/// True when a spec carries any must-understand field, so it commits under v3.
pub fn needs_v3(present_fields: &[u32]) -> bool {
    present_fields
        .iter()
        .any(|f| MUST_UNDERSTAND_FIELDS.contains(f))
}

/// A v3-aware Agent refuses the whole spec if any present must-understand field is not
/// supported by this build. Returns the first unsupported field number.
pub fn check_must_understand(present_fields: &[u32], supported: &[u32]) -> Result<(), u32> {
    for f in present_fields {
        if MUST_UNDERSTAND_FIELDS.contains(f) && !supported.contains(f) {
            return Err(*f);
        }
    }
    Ok(())
}

/// Top-level field numbers of a proto3 message, read from its raw bytes. Generated types
/// drop unknown fields, so the Agent checks the wire bytes itself. `proto` is the encoded
/// message with the salt already removed. Malformed bytes are an error.
pub fn top_level_fields(proto: &[u8]) -> Result<Vec<u32>, String> {
    Ok(scan_fields(proto)?.into_iter().map(|f| f.number).collect())
}

/// One field of a proto message as read from its wire bytes. A length-delimited field's
/// payload is its byte range within the message that was scanned.
#[derive(Debug, Clone)]
pub struct ScannedField {
    pub number: u32,
    pub wire: u64,
    pub payload: std::ops::Range<usize>,
}

/// Field numbers found inside every occurrence of the length-delimited field `outer` of a
/// proto message. Nested bytes that do not scan are an error.
pub fn nested_field_numbers(proto: &[u8], outer: u32) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for f in scan_fields(proto)? {
        if f.number == outer && f.wire == 2 {
            out.extend(top_level_fields(&proto[f.payload])?);
        }
    }
    Ok(out)
}

fn scan_fields(proto: &[u8]) -> Result<Vec<ScannedField>, String> {
    fn varint(b: &[u8], i: &mut usize) -> Result<u64, String> {
        let mut v: u64 = 0;
        for shift in (0..64).step_by(7) {
            let byte = *b.get(*i).ok_or("truncated varint")?;
            *i += 1;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err("varint too long".into())
    }
    let mut out: Vec<ScannedField> = Vec::new();
    let mut i = 0usize;
    while i < proto.len() {
        let tag = varint(proto, &mut i)?;
        let field = u32::try_from(tag >> 3).map_err(|_| "field number out of range")?;
        if field == 0 {
            return Err("field number 0".into());
        }
        let mut payload: std::ops::Range<usize> = 0..0;
        match tag & 7 {
            0 => {
                varint(proto, &mut i)?;
            }
            1 => {
                i = i
                    .checked_add(8)
                    .filter(|&n| n <= proto.len())
                    .ok_or("truncated fixed64")?
            }
            2 => {
                let len =
                    usize::try_from(varint(proto, &mut i)?).map_err(|_| "length too large")?;
                let start = i;
                i = i
                    .checked_add(len)
                    .filter(|&n| n <= proto.len())
                    .ok_or("truncated bytes")?;
                payload = start..i;
            }
            5 => {
                i = i
                    .checked_add(4)
                    .filter(|&n| n <= proto.len())
                    .ok_or("truncated fixed32")?
            }
            _ => return Err("group or reserved wire type".into()),
        }
        out.push(ScannedField {
            number: field,
            wire: tag & 7,
            payload,
        });
    }
    Ok(out)
}

/// The Agent's field admission for a spec whose commitment verified (ADR-045 Amendment 6).
/// A v2 spec is admitted as before, unknown fields included. A v3 spec is admitted only when
/// every must-understand field and every other top-level field is one this build supports.
pub fn admit_spec_fields(spec_bytes: &[u8], supported: &[u32]) -> Result<(), String> {
    admit_at(spec_bytes, SPEC_SALT_BYTES, supported)
}

fn admit_at(spec_bytes: &[u8], payload_offset: usize, supported: &[u32]) -> Result<(), String> {
    let payload = spec_bytes
        .get(payload_offset..)
        .ok_or("the spec is shorter than its salt prefix")?;
    let fields = top_level_fields(payload)?;
    if !needs_v3(&fields) {
        return Ok(());
    }
    if let Err(field) = check_must_understand(&fields, supported) {
        return Err(format!(
            "unsupported must-understand field {field}: refused under spec-v3"
        ));
    }
    if let Some(field) = fields.iter().find(|f| !supported.contains(f)) {
        return Err(format!("unknown field {field}: refused under spec-v3"));
    }
    Ok(())
}

#[cfg(test)]
mod spec_commitment_tests {
    use super::*;

    /// The shared vectors (testdata/spec-commitment-vectors.json), read by Rust and Go alike.
    #[test]
    fn the_shared_vectors_pass_through_the_one_commitment_function() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/spec-commitment-vectors.json")).unwrap();
        let supported: Vec<u32> = doc["supported_fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(
            doc["salt_bytes"].as_u64().unwrap() as usize,
            SPEC_SALT_BYTES
        );
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let spec = hex::decode(case["spec_hex"].as_str().unwrap()).unwrap();
            match case["domain"].as_str() {
                Some(_) => {
                    let got = spec_commitment(&spec).unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(hex::encode(got), case["hash"].as_str().unwrap(), "{name}");
                }
                None => assert!(
                    spec_commitment(&spec).is_err(),
                    "{name}: a malformed spec has no commitment"
                ),
            }
            let admitted = admit_spec_fields(&spec, &supported);
            match case["admit"].as_str().unwrap() {
                "accept" => assert_eq!(admitted, Ok(()), "{name}"),
                _ => {
                    let reason = admitted.expect_err(name);
                    if let Some(want) = case["refusal_contains"].as_str() {
                        assert!(reason.contains(want), "{name}: {reason}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_v2_spec_keeps_its_commitment_and_a_v3_spec_never_gets_the_v2_one() {
        let plain = [0x0a, 0x01, b'x'];
        assert_eq!(
            bare_payload_commitment(&plain).unwrap(),
            spec_hash_v2(&plain)
        );
        let layered = [0x0a, 0x01, b'x', 0x8a, 0x01, 0x00];
        assert_ne!(
            bare_payload_commitment(&layered).unwrap(),
            spec_hash_v2(&layered)
        );
    }

    #[test]
    fn the_salt_prefix_is_skipped_for_the_scan_and_kept_in_the_hash() {
        let mut salted = vec![0xa5u8; SPEC_SALT_BYTES];
        salted.extend_from_slice(&[0x0a, 0x01, b'x']);
        assert_eq!(spec_commitment(&salted).unwrap(), spec_hash_v2(&salted));
        assert!(spec_commitment(&salted[..10]).is_err());
    }

    /// ADR-057 Amendment 4: field 20 (the tenant's composite public key) is a must-understand
    /// field, so a spec that carries it commits under the v3 domain, even when it has no other
    /// v3 field. The plain v2 domain would leave the key outside the rule.
    #[test]
    fn field_20_moves_a_spec_to_the_v3_domain_and_is_in_its_commitment() {
        let plain = [0x0a, 0x01, b'x'];
        let with_key = [0x0a, 0x01, b'x', 0xa2, 0x01, 0x03, b'a', b'b', b'c'];
        assert!(needs_v3(&[1, 20]), "a spec carrying field 20 is v3");
        assert_ne!(
            bare_payload_commitment(&with_key).unwrap(),
            spec_hash_v2(&with_key),
            "field 20 is committed under the v3 domain, not v2"
        );
        let other_key = [0x0a, 0x01, b'x', 0xa2, 0x01, 0x03, b'a', b'b', b'd'];
        assert_ne!(
            bare_payload_commitment(&with_key).unwrap(),
            bare_payload_commitment(&other_key).unwrap(),
            "a different key is a different spec, so the commitment refuses an altered key"
        );
        assert!(!needs_v3(&top_level_fields(&plain).unwrap()));
    }

    /// The database block (field 19) that tenantctl sends carries field 14 = 1. Admission on the
    /// delivery path must not refuse it on the list alone: specdelivery owns the switch and refuses
    /// the block there, with a named reason, unless the managed database switch is on.
    #[test]
    fn a_database_block_spec_is_admitted_to_specdelivery_by_this_build() {
        let mut spec = vec![0xa5u8; SPEC_SALT_BYTES];
        spec.extend_from_slice(&[0x9a, 0x01, 0x02, 0x70, 0x01]); // field 19 holding field 14 = 1
        assert_eq!(
            admit_spec_fields(&spec, crate::delivery::SUPPORTED_DEPLOY_FIELDS),
            Ok(()),
            "a build with the database path must pass field 19 on to specdelivery"
        );
    }

    /// Field 20 is admitted only by a build that supports it: an Agent whose supported list
    /// lacks 20 refuses the spec as an unknown must-understand field.
    #[test]
    fn field_20_is_admitted_only_where_it_is_supported() {
        let mut spec = vec![0xa5u8; SPEC_SALT_BYTES];
        spec.extend_from_slice(&[0x0a, 0x01, b'x', 0xa2, 0x01, 0x03, b'a', b'b', b'c']);
        let without_20 = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 18];
        let refused = admit_spec_fields(&spec, &without_20).expect_err("unsupported");
        assert!(refused.contains("20"), "{refused}");
        assert_eq!(
            admit_spec_fields(&spec, crate::delivery::SUPPORTED_DEPLOY_FIELDS),
            Ok(()),
            "this build supports field 20"
        );
    }

    /// IS1: field 13 (image signatures) is in the accepted list, so a signed spec that also
    /// carries field 18 or 20 is admitted. Without 13 in the list it was refused as unknown.
    #[test]
    fn a_signed_spec_carrying_field_18_or_20_is_admitted() {
        let mut spec = vec![0xa5u8; SPEC_SALT_BYTES];
        spec.extend_from_slice(&[0x6a, 0x03, 0x0a, 0x01, b'x']); // field 13
        spec.extend_from_slice(&[0x92, 0x01, 0x01, b'y']); // field 18
        spec.extend_from_slice(&[0xa2, 0x01, 0x01, b'z']); // field 20
        assert_eq!(
            admit_spec_fields(&spec, crate::delivery::SUPPORTED_DEPLOY_FIELDS),
            Ok(()),
            "this build supports field 13 alongside 18 and 20"
        );
        let without_13 = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 18, 20];
        let refused = admit_spec_fields(&spec, &without_13).expect_err("13 unsupported");
        assert!(refused.contains("13"), "{refused}");
    }

    /// A salt whose first bytes read as a length-delimited field covering the rest of the
    /// spec must not hide a must-understand field behind it: the scan starts after the salt.
    #[test]
    fn a_salt_that_looks_like_a_length_prefix_cannot_hide_a_must_understand_field() {
        let mut spec = vec![0x7a, 0x28];
        spec.resize(SPEC_SALT_BYTES, 0xa5);
        spec.extend_from_slice(&[0x0a, 0x04, b'p', b'p', b'p', b'1']);
        spec.extend_from_slice(&[0x9a, 0x01, 0x03, b'a', b'b', b'c']);
        assert!(spec_commitment(&spec).unwrap() != spec_hash_v2(&spec));
        assert!(admit_spec_fields(&spec, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]).is_err());
    }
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

/// SCALE-encodes `Era::Mortal(MORTAL_ERA_PERIOD, anchor)` byte-for-byte
/// as sp-runtime does (sp-runtime-48's src/generic/era.rs --
/// `Era::mortal` + `Encode`): period 64 is a power of two in [4, 65536]
/// (the clamp is the identity), the quantize factor is
/// `max(period >> 12, 1)` = 1, the phase is `anchor % 64`, and the
/// encoding is a little-endian u16
/// `(period.trailing_zeros() - 1).clamp(1, 15) | (phase << 4)`.
///
/// The mirror of the Go bridge's `encodeMortalEra` (registrar.go) --
/// the cross-language golden vectors pin the two to the same bytes.
pub fn encode_mortal_era(anchor: u64) -> [u8; 2] {
    let phase = anchor % MORTAL_ERA_PERIOD;
    // (period.trailing_zeros() - 1).clamp(1, 15) -- computed, not
    // hardcoded, so a period change moves it the SDK's way.
    let low = ((MORTAL_ERA_PERIOD.trailing_zeros() - 1) as u16).clamp(1, 15);
    let encoded = low | (phase as u16) << 4;
    encoded.to_le_bytes()
}

/// The `extra` field of a signed extrinsic (ADR-046/#230): the MORTAL
/// era's 2-byte encoding anchored at `era_anchor` (the verified
/// finalized head -- the #277 note's anchor) ++ compact(nonce) ++
/// compact(tip). The pre-#230 shape was Immortal era (1 byte, 0x00) ++
/// the same two compacts; the runtime now refuses Immortal
/// (CheckMortalEra), and ChargeTransactionPayment kept ChargeTip's tip
/// wire format (ADR-046 §1: the same bytes).
pub fn extrinsic_extra(nonce: u64, tip: u64, era_anchor: u64) -> Vec<u8> {
    let mut extra = encode_mortal_era(era_anchor).to_vec();
    extra.extend_from_slice(&compact_encode(nonce));
    extra.extend_from_slice(&compact_encode(tip));
    extra
}

/// The payload an extrinsic signature is computed over (registrar.go
/// `signCall`): `call ++ extra ++ spec_version(u32 LE) ++
/// transaction_version(u32 LE) ++ genesis ++ era_implicit`, blake2b-256-
/// hashed when longer than 256 bytes.
///
/// `era_implicit` is the runtime's CheckMortality implicit: the hash of
/// the era's BIRTH block. For a mortal era anchored at H (valid over
/// [H, H+64)), the birth block IS H for every validation block in the
/// window, so the Agent passes its verified finalized head's hash. (An
/// Immortal era's birth block was 0 -- the genesis -- which is why the
/// pre-#230 payload ended in the genesis hash twice; the runtime
/// refuses Immortal now, and the second genesis is gone.)
///
/// Returns the exact bytes the Ed25519 key signs -- the Agent's identity key
/// (ADR-044 §1.2), so a signature here can never be replayed as one of the
/// Agent's `openinfra-…-v1\0`-prefixed messages and vice versa (ADR-044 §7's
/// domain-binding point: this payload is additionally bound to the genesis
/// hash, which differs per network, and to the era anchor, which bounds
/// the replay window).
pub fn extrinsic_signing_payload(
    call: &[u8],
    extra: &[u8],
    version: &RuntimeVersionPair,
    genesis: &[u8; 32],
    era_implicit: &[u8; 32],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(call.len() + extra.len() + 72);
    payload.extend_from_slice(call);
    payload.extend_from_slice(extra);
    payload.extend_from_slice(&version.spec_version.to_le_bytes());
    payload.extend_from_slice(&version.transaction_version.to_le_bytes());
    payload.extend_from_slice(genesis);
    payload.extend_from_slice(era_implicit);
    if payload.len() > SIGNING_PAYLOAD_HASH_THRESHOLD {
        blake2_256(&payload).to_vec()
    } else {
        payload
    }
}

/// Assembles the full signed extrinsic around an already-computed signature
/// (registrar.go `signCall`):
/// `[0x80 | ext_version, 0x00 (MultiAddress::Id variant -- NOT the era;
/// the era rides inside `extra` as its first bytes), account(32), 0x00
/// (Ed25519 signature type), signature(64), extra, call]`,
/// length-prefixed with compact(uint).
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
    body.push(0x00); // MultiAddress::Id -- the signer is an account id, not an index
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

    /// DP18: a database block (field 19) holding field 1 and an undefined field 14 must
    /// expose both sub-field numbers, so the admission can refuse the unknown one.
    /// Bytes: 0x9a 0x01 = tag 19/wire 2; 0x04 = length; 0x08 0x01 = field 1; 0x70 0x01 = field 14.
    #[test]
    fn dp18_nested_database_block_fields_are_read_from_the_wire() {
        let bytes = [0x9a, 0x01, 0x04, 0x08, 0x01, 0x70, 0x01];
        assert_eq!(nested_field_numbers(&bytes, 19).unwrap(), vec![1, 14]);
        assert_eq!(top_level_fields(&bytes).unwrap(), vec![19]);
    }

    #[test]
    fn dp18_a_message_without_the_block_has_no_sub_fields() {
        let bytes = [0x08, 0x01];
        assert!(nested_field_numbers(&bytes, 19).unwrap().is_empty());
    }

    #[test]
    fn dp18_a_truncated_block_is_an_error_not_an_empty_list() {
        // Length 5 but only 2 payload bytes.
        let bytes = [0x9a, 0x01, 0x05, 0x08, 0x01];
        assert!(nested_field_numbers(&bytes, 19).is_err());
    }

    /// DP18: the shared database-block vectors (testdata/database-block-vectors.json), read by
    /// Rust and Go alike. Each case's nested field numbers must match exactly, or both must fail.
    #[test]
    fn dp18_shared_database_block_vectors_match_the_go_scan() {
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            payload_hex: String,
            nested: Option<Vec<u32>>,
        }
        #[derive(serde::Deserialize)]
        struct File {
            outer_field: u32,
            cases: Vec<Case>,
        }
        let doc: File =
            serde_json::from_str(include_str!("../testdata/database-block-vectors.json")).unwrap();
        for c in doc.cases {
            let payload = hex::decode(&c.payload_hex).unwrap();
            let got = nested_field_numbers(&payload, doc.outer_field);
            match c.nested {
                Some(want) => assert_eq!(got.unwrap(), want, "{}", c.name),
                None => assert!(got.is_err(), "{}: a truncated block must fail", c.name),
            }
        }
    }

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

    // --- ADR-045 slice 2: delivery locators, encryption key, clock, v2 hash

    /// Builds a `DeliveryLocators` value the way the on-chain half writes
    /// one: compact count + count × 128-byte locators.
    fn encode_delivery_locators(locators: [&[u8; 128]; 2], count: usize) -> Vec<u8> {
        let mut out = compact_encode(count as u64);
        for locator in locators.iter().take(count) {
            out.extend_from_slice(*locator);
        }
        out
    }

    fn locator_with(prefix: u8) -> [u8; 128] {
        let mut locator = [0u8; 128];
        for (index, byte) in locator.iter_mut().enumerate() {
            *byte = if index < 5 {
                prefix.wrapping_add(index as u8)
            } else {
                0
            };
        }
        locator
    }

    #[test]
    fn delivery_locators_decode_round_trip_and_refuse_malformed() {
        let one = locator_with(0x61); // "abcde" zero-padded
        let two = locator_with(0x66);
        // One locator.
        let encoded = encode_delivery_locators([&one, &two], 1);
        assert_eq!(encoded.len(), 1 + 128);
        assert_eq!(
            decode_delivery_locators(&encoded).expect("decode"),
            vec![one.to_vec()]
        );
        // Both locators (the ADR-045 §4 bound).
        let encoded = encode_delivery_locators([&one, &two], 2);
        assert_eq!(encoded.len(), 1 + 256);
        assert_eq!(
            decode_delivery_locators(&encoded).expect("decode"),
            vec![one.to_vec(), two.to_vec()]
        );
        // Zero locators (an empty entry decodes to none).
        assert!(decode_delivery_locators(&compact_encode(0))
            .expect("decode")
            .is_empty());
        // Refusals: truncated, trailing bytes, out-of-bound count.
        assert!(decode_delivery_locators(&encoded[..encoded.len() - 1]).is_err());
        let mut over_bound = compact_encode(3);
        over_bound.extend_from_slice(&[0u8; 3 * 128]);
        assert!(
            decode_delivery_locators(&over_bound).is_err(),
            "count 3 above the bound of 2"
        );
        let mut trailing = encode_delivery_locators([&one, &two], 1);
        trailing.push(0x00);
        assert!(decode_delivery_locators(&trailing).is_err());
        assert!(decode_delivery_locators(&[]).is_err());
    }

    #[test]
    fn delivery_locators_prefix_is_the_shared_32_byte_head() {
        let prefix = delivery_locators_map_prefix();
        let key = delivery_locators_storage_key(7);
        assert_eq!(&key[..32], &prefix[..]);
        assert_eq!(key.len(), 32 + 16 + 8);
        assert_eq!(lease_id_from_map_key(&key).expect("key"), 7);
        // Distinct from the other Scheduling maps' prefixes.
        assert_ne!(prefix, scheduled_leases_map_prefix());
        assert_ne!(prefix, leases_map_prefix());
    }

    #[test]
    fn encryption_key_decode_is_exact_length() {
        let key = encryption_keys_storage_key(&[0x11; 32]);
        assert_eq!(key.len(), 32 + 16 + 32);
        assert_eq!(key[..16], twox128(PROVIDER_REGISTRY_PALLET_NAME.as_bytes()));
        assert_eq!(key[16..32], twox128(b"EncryptionKeys"));

        let mut value = [0xabu8; ENCRYPTION_KEY_LEN];
        value[0] = 0x01;
        assert_eq!(decode_encryption_key(&value).expect("decode"), value);
        assert!(decode_encryption_key(&value[..ENCRYPTION_KEY_LEN - 1]).is_err());
        assert!(decode_encryption_key(&[0u8; ENCRYPTION_KEY_LEN + 1]).is_err());
    }

    #[test]
    fn timestamp_now_key_and_decode() {
        let key = timestamp_now_storage_key();
        assert_eq!(key.len(), 32, "a ValueQuery key has no map tail");
        assert_eq!(key[..16], twox128(TIMESTAMP_PALLET_NAME.as_bytes()));
        assert_eq!(key[16..], twox128(b"Now"));
        assert_eq!(
            decode_timestamp_now(&1_700_000_000_000u64.to_le_bytes()).expect("decode"),
            1_700_000_000_000
        );
        assert!(decode_timestamp_now(&[0u8; 7]).is_err());
        assert!(decode_timestamp_now(&[0u8; 9]).is_err());
    }

    // --- cross-language pins for ADR-045 slice 2's new keys ----------------
    //
    // PROVENANCE: generated by the Go side (control-plane's
    // blockchainbridge.StorageKeys surface -- the mailbox + tenant client's
    // derivation) and pinned here: the two stacks must derive byte-identical
    // keys for the new storage items, or the mailbox/tenant would validate
    // and read against keys the chain (and the Agent) never wrote. The Go
    // side carries the same values (storagekeys_test.go).
    #[test]
    fn slice2_storage_keys_match_the_go_derivation() {
        // twox128 of the new pallet/item names.
        assert_eq!(
            hex::encode(twox128(b"DeliveryLocators")),
            "d99040258df00d6a8d65d09e61bf359d"
        );
        assert_eq!(
            hex::encode(twox128(b"ProviderRegistry")),
            "8ae833e7616670f24357a8868c9c30cd"
        );
        assert_eq!(
            hex::encode(twox128(b"EncryptionKeys")),
            "92cf1b742637570366a1cd074ba35270"
        );
        assert_eq!(
            hex::encode(twox128(b"Timestamp")),
            "f0c365c3cf59d671eb72da0e7a4113c4"
        );
        assert_eq!(
            hex::encode(twox128(b"Now")),
            "9f1f0515f462cdcf84e0f1d6045dfcbb"
        );

        // The full keys: DeliveryLocators[7], Timestamp::Now, and
        // EncryptionKeys[0x11, 0x22, 0 ... 0] (the Go test's fixed account).
        assert_eq!(
            hex::encode(delivery_locators_storage_key(7)),
            "4214f4b7aac0525ecca0973cf29156d4d99040258df00d6a8d65d09e61bf359da5e47192376d46472707aad6430c235b0700000000000000"
        );
        assert_eq!(
            hex::encode(timestamp_now_storage_key()),
            "f0c365c3cf59d671eb72da0e7a4113c49f1f0515f462cdcf84e0f1d6045dfcbb"
        );
        let mut account = [0u8; 32];
        account[0] = 0x11;
        account[1] = 0x22;
        assert_eq!(
            hex::encode(encryption_keys_storage_key(&account)),
            "8ae833e7616670f24357a8868c9c30cd92cf1b742637570366a1cd074ba352709657e0bb742ebedc4a95d440b5ea82221122000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn spec_hash_v2_matches_the_committed_cross_language_vectors() {
        // The vectors #291 committed (control-plane/internal/blockchainbridge/
        // testdata/spec-hash-v2.json, generated by the pallet-scheduling Rust
        // test and verified by the Go bridge's test): the Agent's side of the
        // formula must reproduce them exactly. Cross-directory read, the same
        // convention verifier.rs's drift guard uses.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../control-plane/internal/blockchainbridge/testdata/spec-hash-v2.json");
        let contents = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!(
                "could not read the spec-hash v2 vectors at {}: {error}",
                path.display()
            )
        });
        let fixtures: serde_json::Value = serde_json::from_str(&contents).expect("valid JSON");
        let vectors = fixtures["vectors"].as_array().expect("vectors array");
        assert!(!vectors.is_empty());
        for vector in vectors {
            let name = vector["name"].as_str().expect("name");
            let spec_bytes =
                hex::decode(vector["spec_bytes_hex"].as_str().expect("spec_bytes")).expect("hex");
            let want =
                hex::decode(vector["spec_hash_v2_hex"].as_str().expect("hash")).expect("hex");
            let got = spec_hash_v2(&spec_bytes);
            assert_eq!(
                hex::encode(got),
                hex::encode(&want),
                "vector {name} drifted"
            );
        }
        // The domain itself, pinned: the NUL-terminated "openinfra-spec-v2".
        assert_eq!(SPEC_HASH_DOMAIN_V2, b"openinfra-spec-v2\0");
    }

    // --- extrinsic signing payload (Go signCall parity) -------------------

    // GO vector inputs (fixed): account = 0x01..0x20, call = pallet-scheduling
    // confirm_deployed_by_provider encoding (pallet index 19, call_index 4,
    // lease_id = 1 as the fixed 8-byte LE u64 the A1 pallet declares -- no
    // #[codec(compact)], correcting design §4.2's wording), nonce = 7,
    // tip = 0, spec_version = 7, transaction_version = 4,
    // genesis = 0xaa..aa, MORTAL era anchored at number 1000 with
    // anchor hash = 0xbb..bb (ADR-046/#230: the #277 note's mortal era,
    // the anchor hash being the CheckMortality implicit the signature
    // payload binds), key seed = 0x01..0x20 (ed25519).
    // GO outputs pinned below, generated by the standalone Go program
    // running the bridge's signCall verbatim (the same idiom as the
    // pre-#230 vectors -- its PROVENANCE note above).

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
        let anchor_hash = [0xbbu8; 32];
        let extra = extrinsic_extra(7, 0, 1000);

        let payload = extrinsic_signing_payload(&call, &extra, &version, &genesis, &anchor_hash);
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
        // A call longer than the threshold forces the hash path (registrar.go):
        // the signed payload is exactly blake2_256 of the un-hashed
        // concatenation.
        let long_call = vec![0xcdu8; 300];
        let version = RuntimeVersionPair {
            spec_version: 7,
            transaction_version: 4,
        };
        let genesis = [0xaau8; 32];
        let anchor_hash = [0xbbu8; 32];
        let extra = extrinsic_extra(7, 0, 1000);
        let payload =
            extrinsic_signing_payload(&long_call, &extra, &version, &genesis, &anchor_hash);
        assert_eq!(payload.len(), 32);
        let mut unhashed = long_call.clone();
        unhashed.extend_from_slice(&extra);
        unhashed.extend_from_slice(&7u32.to_le_bytes());
        unhashed.extend_from_slice(&4u32.to_le_bytes());
        unhashed.extend_from_slice(&genesis);
        unhashed.extend_from_slice(&anchor_hash);
        assert_eq!(payload, blake2_256(&unhashed));
        // GO vector: the same 300-byte-call signCall output, hashed payload
        // pinned byte-for-byte against the Go bridge's blake2b.Sum256 path.
        assert_eq!(hex::encode(&payload), GO_HASHED_PAYLOAD_HEX);
    }

    #[test]
    fn mortal_era_encoding_matches_the_sp_runtime_arithmetic() {
        // The phase arithmetic pinned against the Go bridge's
        // encodeMortalEra (same program, same inputs -- sp-runtime-48's
        // Era::mortal + Encode: phase = anchor % 64, quantize factor 1,
        // low nibble = trailing_zeros(64) - 1 = 5, u16 LE):
        //   era(0)    = 0500  (phase 0)
        //   era(1)    = 1500  (phase 1)
        //   era(63)   = f503  (phase 63 -- the u16 crosses a byte: 5|63<<4)
        //   era(64)   = 0500  (phase 0 again -- the window wraps)
        //   era(100)  = 4502  (phase 36)
        //   era(1000) = 8502  (phase 40 -- the golden-vector anchor)
        //   era(65535)= f503  (phase 63)
        assert_eq!(encode_mortal_era(0), [0x05, 0x00]);
        assert_eq!(encode_mortal_era(1), [0x15, 0x00]);
        assert_eq!(encode_mortal_era(63), [0xf5, 0x03]);
        assert_eq!(encode_mortal_era(64), [0x05, 0x00]);
        assert_eq!(encode_mortal_era(100), [0x45, 0x02]);
        assert_eq!(encode_mortal_era(1000), [0x85, 0x02]);
        assert_eq!(encode_mortal_era(65535), [0xf5, 0x03]);
        // The extra field carries the era FIRST (the tuple order:
        // CheckMortality's era is the extension ahead of CheckNonce and
        // ChargeTransactionPayment) -- 2 era bytes + the two compacts.
        let extra = extrinsic_extra(7, 0, 1000);
        assert_eq!(extra.len(), 4);
        assert_eq!(&extra[..2], &encode_mortal_era(1000));
        assert_eq!(
            &extra[2..],
            &[compact_encode(7), compact_encode(0)].concat()[..]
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
        "1304010000000000000085021c000700000004000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const GO_SIGNED_EXTRINSIC_HEX: &str =
        "c50184000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20004d4a108976676687a8af50d7dbb2c34dd9ae3b079ba6689da35d3e18c0f17405106fed1929788999203e3c7bf2e953fa257695914315dab30abe89841393cb0585021c0013040100000000000000";
    const GO_HASHED_PAYLOAD_HEX: &str =
        "8a0d1414f3755e2e8634c58a5678f7461511c85d1f7d3459d915c6c8196375d0";
}

#[cfg(test)]
mod field_17_admission_tests {
    use super::*;

    /// ADR-077 (field 17): a spec carrying image layers passes the spec check with the list the
    /// delivery admits, and is refused as unsupported without field 17 in that list. The refusal
    /// while the image layers source is off is tested in specdelivery.
    #[test]
    fn a_spec_with_image_layers_passes_the_check_only_with_field_17_supported() {
        // The salt prefix, then one top-level field 17 (wire type 2) of one byte.
        let mut spec = vec![0u8; SPEC_SALT_BYTES];
        spec.extend_from_slice(&[0x8a, 0x01, 0x01, 0x00]);
        assert!(
            admit_spec_fields(&spec, crate::delivery::SUPPORTED_DEPLOY_FIELDS).is_ok(),
            "field 17 is not admitted by the supported list"
        );
        assert!(admit_spec_fields(&spec, &[1, 2, 16, 18, 20]).is_err());
    }
}
