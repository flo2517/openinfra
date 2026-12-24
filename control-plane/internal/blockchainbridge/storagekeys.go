package blockchainbridge

// Exported storage-key derivations and SCALE primitives for the components
// OUTSIDE the bridge that read the same finalized chain storage: the #229
// slice 2 mailbox service (internal/mailbox validates PutEnvelope against
// Leases/DeployConfirmations) and the tenant client (pkg/tenantclient
// reads ScheduledWorkloads/Leases/EncryptionKeys after signing
// schedule_workload). The bridge's own encoders stay private and untouched
// (registrar.go); this file is their reusable, vector-pinned surface -- the
// same derivations, exported, so a second Go consumer cannot drift from the
// first by re-implementing them.
//
// Every layout constant here is pinned by the SAME golden vectors the Rust
// agent-chain codec's tests carry (codec.rs's GO_* constants, generated from
// these encoders): a byte mismatch between the two stacks is a build failure,
// not a runtime surprise. The new keys (DeliveryLocators, EncryptionKeys,
// Timestamp::Now) are pinned in both directions by
// storagekeys_test.go's committed values, which the Rust codec tests mirror.

import (
	"encoding/hex"

	"golang.org/x/crypto/blake2b"
)

// Twox128 is the exported XXH64-based twox128 (registrar.go's `twox128`):
// XXH64(seed 0) little-endian in the first 8 bytes, XXH64(seed 1) in the
// next 8 -- the same construction smoldot uses for Substrate storage keys.
func Twox128(value []byte) []byte {
	return twox128(value)
}

// CompactUint is the exported SCALE compact-unsigned encoding (registrar.go's
// `compactUint`): single-byte for values < 2^6, two-byte for < 2^14,
// four-byte for < 2^30, else mode-3 big-integer with trailing zero bytes
// trimmed (down to 4).
func CompactUint(value uint64) []byte {
	return compactUint(value)
}

// MapStorageKey is the exported `Blake2_128Concat` StorageMap key derivation
// (registrar.go's `mapStorageKey`, generalized to any key length -- the
// bridge's own variant is fixed to 32-byte keys):
// `twox128(pallet) ++ twox128(item) ++ blake2_128(scale_key) ++ scale_key`,
// returned as the "0x"-prefixed hex string RPCClient.Storage takes.
func MapStorageKey(pallet, item string, keyValue []byte) string {
	key := append(twox128([]byte(pallet)), twox128([]byte(item))...)
	return "0x" + hex.EncodeToString(append(key, blake2128Concat(keyValue)...))
}

// DoubleMapStorageKey is the key of a storage double map whose two keys both
// use Blake2_128Concat.
func DoubleMapStorageKey(pallet, item string, first, second []byte) string {
	key := append(twox128([]byte(pallet)), twox128([]byte(item))...)
	key = append(key, blake2128Concat(first)...)
	return "0x" + hex.EncodeToString(append(key, blake2128Concat(second)...))
}

// Blake2128Concat is Substrate's Blake2_128Concat of a storage map key.
func Blake2128Concat(value []byte) []byte {
	return blake2128Concat(value)
}

// Twox64Concat is Substrate's Twox64Concat of a storage map key.
func Twox64Concat(value []byte) []byte {
	return append(twox64(value), value...)
}

func blake2128Concat(value []byte) []byte {
	// A nil key is always valid; the constructor can only reject invalid key sizes.
	digest, _ := blake2b.New(16, nil)
	_, _ = digest.Write(value)
	return append(digest.Sum(nil), value...)
}

func u64KeyBytes(value uint64) []byte {
	encoded := make([]byte, 8)
	encoded[0] = byte(value)
	encoded[1] = byte(value >> 8)
	encoded[2] = byte(value >> 16)
	encoded[3] = byte(value >> 24)
	encoded[4] = byte(value >> 32)
	encoded[5] = byte(value >> 40)
	encoded[6] = byte(value >> 48)
	encoded[7] = byte(value >> 56)
	return encoded
}

// LeaseStorageKey is `pallet_lease::Leases[lease_id]` -- byte-identical to
// the bridge's own private `leaseStorageKey` (the vector test pins both to
// the same committed value).
func LeaseStorageKey(leaseID uint64) string {
	return leaseStorageKey(leaseID)
}

// ScheduledLeasesStorageKey is `pallet_scheduling::ScheduledLeases[lease_id]`.
func ScheduledLeasesStorageKey(leaseID uint64) string {
	return MapStorageKey("Scheduling", "ScheduledLeases", u64KeyBytes(leaseID))
}

// DeployConfirmationsStorageKey is `pallet_scheduling::DeployConfirmations[lease_id]`.
func DeployConfirmationsStorageKey(leaseID uint64) string {
	return MapStorageKey("Scheduling", "DeployConfirmations", u64KeyBytes(leaseID))
}

// MeshMembershipStorageKey is `pallet_mesh::Memberships[lease_id]` (ADR-065).
func MeshMembershipStorageKey(leaseID uint64) string {
	return MapStorageKey("Mesh", "Memberships", u64KeyBytes(leaseID))
}

// MeshNetworkStorageKey is `pallet_mesh::Networks[consumer][network_tag]`:
// both keys are Blake2_128Concat.
func MeshNetworkStorageKey(consumer, networkTag [32]byte) string {
	second, _ := blake2b.New(16, nil)
	_, _ = second.Write(networkTag[:])
	return MapStorageKey("Mesh", "Networks", consumer[:]) +
		hex.EncodeToString(append(second.Sum(nil), networkTag[:]...))
}

// DeliveryLocatorsStorageKey is `pallet_scheduling::DeliveryLocators[lease_id]`
// -- ADR-045 §4's bounded `delivery` argument's storage (issue #229 slice
// 2's on-chain half): the value is the SCALE encoding of
// `BoundedVec<[u8; 128], 2>` (compact count + count × 128-byte locators).
func DeliveryLocatorsStorageKey(leaseID uint64) string {
	return MapStorageKey("Scheduling", "DeliveryLocators", u64KeyBytes(leaseID))
}

// EncryptionKeysStorageKey is `pallet_provider_registry::EncryptionKeys[account]`
// -- ADR-045 §3's dedicated provider encryption key (#291): the 1216-byte
// X-Wing encapsulation key, absence IS the "no key" state.
func EncryptionKeysStorageKey(account [32]byte) string {
	return MapStorageKey("ProviderRegistry", "EncryptionKeys", account[:])
}

// TimestampNowStorageKey is `frame_timestamp`/`pallet_timestamp::Now` -- the
// chain's own clock (u64 LE milliseconds), a ValueQuery: the fixed 32-byte
// prefix with no map tail.
func TimestampNowStorageKey() string {
	key := append(twox128([]byte("Timestamp")), twox128([]byte("Now"))...)
	return "0x" + hex.EncodeToString(key)
}

// GatewayRecordStorageKey is Gateway::Gateways[account] (ADR-069 G1, the gateway
// registry): the runtime's pallet name, then the Blake2_128Concat account key.
func GatewayRecordStorageKey(account []byte) string {
	return MapStorageKey("Gateway", "Gateways", account)
}
