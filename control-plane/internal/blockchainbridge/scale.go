package blockchainbridge

// Issue #51 slice 1 (design docs/51-streaming-payments-design.md §4):
// the minimal hand-rolled SCALE encoder for pallet-escrow's settlement
// calls. Like registrar.go's existing byte assembly (and every other
// codec in this package), these encoders are deliberately hand-maintained
// copies of the runtime's wire shapes, not generated from metadata: the
// three calls below have fixed-width, compact-free argument lists, so a
// few dozen lines of LittleEndian appends are the whole encoder, and the
// golden vectors in scale_test.go pin the exact bytes against the pallet's
// own declaration order.
//
// The load-bearing correctness anchor is pallet_escrow's
// MeteringSummary::metering_signing_payload (blockchain/pallets/escrow/
// src/lib.rs): the on-chain verification of a streamed/terminal evidence
// signature is an Ed25519 verify over exactly the SCALE tuple encoded
// here minus the signature field, in declaration order:
//
//	lease_id u64, sequence u64, period_start u32, period_end u32,
//	cpu_core_seconds u64, ram_mb_seconds u64, storage_gb_seconds u64,
//	network_egress_mb u64, network_ingress_mb u64, gpu_seconds u64,
//	metering_schema_version u16, signature [u8; 64]
//
// Every integer is fixed-width little-endian (no compact encoding
// appears anywhere in these argument lists), which is why this encoder
// needs no compactUint at all.
//
// Block-number width: the runtime's Block type is
// frame::runtime::types_common::BlockOf (blockchain/runtime/src/lib.rs),
// whose header number type is u32 (verified against polkadot-sdk's
// types_common at implementation time; TestRuntimeBlockNumberIsU32 in
// scale_test.go fails if the runtime's Block alias stops referencing
// BlockOf). The converter that feeds PeriodStart/PeriodEnd below
// (escrow.go) range-checks against u32 and fails closed, so a runtime
// that ever widens BlockNumber produces a loud conversion error rather
// than silently truncated block numbers -- the same fail-closed
// discipline as the spec-version drift guard.

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// escrowPalletIndex is pallet_escrow's construct_runtime index
	// (blockchain/runtime/src/lib.rs, #[runtime::pallet_index(17)]).
	escrowPalletIndex = 17
	// fundEscrowCallIndex, completeAndPayoutCallIndex and
	// streamSettleCallIndex are the pallet's own #[pallet::call_index]
	// values for fund_escrow (0), complete_and_payout (1) and
	// stream_settle (8).
	fundEscrowCallIndex        = 0
	completeAndPayoutCallIndex = 1
	streamSettleCallIndex      = 8
)

// OnchainMeteringSummary mirrors pallet_escrow's MeteringSummary
// (blockchain/pallets/escrow/src/lib.rs) field for field, in declaration
// order. PeriodStart/PeriodEnd are on-chain BlockNumbers (u32), NOT the
// Unix seconds the Agent signs: the relay converts at submission time
// (escrow.go, design §3.3). The conversion is bookkeeping only -- the
// on-chain charge is computed from the signed usage counters, never from
// the period length (design J2) -- but the signature field covers the
// converted values, because metering_signing_payload encodes exactly
// these fields.
//
// KNOWN GAP (escalated to the main thread, issue #51): the signature the
// Agent produces today covers agent-api's metering_signed_bytes
// (METERING_DOMAIN ++ big-endian fields incl. workload_id and the string
// lease_id), which is a different byte sequence from
// metering_signing_payload and can never verify on-chain against it.
// This encoder faithfully carries whatever signature the evidence row
// holds; closing the gap requires a provider-agent or pallet change,
// both out of this slice's scope.
type OnchainMeteringSummary struct {
	LeaseID               uint64
	Sequence              uint64
	PeriodStart           uint32
	PeriodEnd             uint32
	CPUCoreSeconds        uint64
	RAMMBSeconds          uint64
	StorageGBSeconds      uint64
	NetworkEgressMB       uint64
	NetworkIngressMB      uint64
	GPUSeconds            uint64
	MeteringSchemaVersion uint16
	Signature             [64]byte
}

// OnchainPriceSchedule mirrors pallet_escrow's PriceSchedule: the four
// u64 rates committed at fund_escrow time and immutable afterwards.
type OnchainPriceSchedule struct {
	CPUCoreSecond   uint64
	RAMMBSecond     uint64
	StorageGBSecond uint64
	NetworkMB       uint64
}

// meteringSummaryEncodedLength is OnchainMeteringSummary's fixed SCALE
// width: 8+8+4+4+8*6+2+64 (six usage counters: cpu, ram, storage,
// egress, ingress, gpu). Documented here so callers (and tests) can
// assert the encoder produced exactly the expected width.
const meteringSummaryEncodedLength = 8 + 8 + 4 + 4 + 8*6 + 2 + 64

// EncodeMeteringSummary SCALE-encodes the summary tuple exactly as
// pallet_escrow's metering_signing_payload does for its first eleven
// fields plus the signature -- i.e. the full argument bytes the pallet
// decodes, and (minus the trailing 64 signature bytes) the exact message
// the pallet's Ed25519 verify covers.
func EncodeMeteringSummary(summary OnchainMeteringSummary) []byte {
	encoded := make([]byte, 0, meteringSummaryEncodedLength)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.LeaseID)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.Sequence)
	encoded = binary.LittleEndian.AppendUint32(encoded, summary.PeriodStart)
	encoded = binary.LittleEndian.AppendUint32(encoded, summary.PeriodEnd)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.CPUCoreSeconds)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.RAMMBSeconds)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.StorageGBSeconds)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.NetworkEgressMB)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.NetworkIngressMB)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.GPUSeconds)
	encoded = binary.LittleEndian.AppendUint16(encoded, summary.MeteringSchemaVersion)
	encoded = append(encoded, summary.Signature[:]...)
	return encoded
}

// EncodeStreamSettleCall builds pallet-escrow's stream_settle call bytes
// (call index 8): the call envelope [pallet, call] followed by its
// arguments in declaration order -- lease_id u64 then the evidence
// tuple. Direct-signed-call submission (design J6) passes these bytes to
// Registrar.submitSigned unwrapped: stream_settle is ensure_signed, so
// the bridge account is the origin, not a sudo wrapper.
func EncodeStreamSettleCall(leaseID uint64, summary OnchainMeteringSummary) ([]byte, error) {
	if summary.LeaseID != leaseID {
		return nil, fmt.Errorf(
			"evidence lease_id %d does not match the call's lease_id %d (pallet-escrow would reject LeaseIdMismatch)",
			summary.LeaseID, leaseID,
		)
	}
	call := []byte{escrowPalletIndex, streamSettleCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	return append(call, EncodeMeteringSummary(summary)...), nil
}

// EncodeCompleteAndPayoutCall builds pallet-escrow's complete_and_payout
// call bytes (call index 1) -- the terminal settlement call, same
// argument shape as stream_settle.
func EncodeCompleteAndPayoutCall(leaseID uint64, summary OnchainMeteringSummary) ([]byte, error) {
	if summary.LeaseID != leaseID {
		return nil, fmt.Errorf(
			"evidence lease_id %d does not match the call's lease_id %d (pallet-escrow would reject LeaseIdMismatch)",
			summary.LeaseID, leaseID,
		)
	}
	call := []byte{escrowPalletIndex, completeAndPayoutCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	return append(call, EncodeMeteringSummary(summary)...), nil
}

// EncodeFundEscrowCall builds pallet-escrow's fund_escrow call bytes
// (call index 0): lease_id u64, provider AccountId [u8;32], max_charge
// u64, price PriceSchedule (four u64s), metering_schema_version u16.
//
// Slice 1 encodes it for completeness and test coverage only: funding is
// a slice-3 concern that requires a tenant-held key signing a real
// extrinsic relayed unmodified (design §6 Q1, ADR-029 §3) -- the Control
// Plane must never construct AND sign a funding call itself, because the
// payer identity in that call is the signer, and the CP is not the
// tenant. This function exists so the encoder surface is complete and
// golden-tested; nothing in the relay calls it.
func EncodeFundEscrowCall(
	leaseID uint64,
	provider [32]byte,
	maxCharge uint64,
	price OnchainPriceSchedule,
	meteringSchemaVersion uint16,
) []byte {
	call := []byte{escrowPalletIndex, fundEscrowCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	call = append(call, provider[:]...)
	call = binary.LittleEndian.AppendUint64(call, maxCharge)
	call = binary.LittleEndian.AppendUint64(call, price.CPUCoreSecond)
	call = binary.LittleEndian.AppendUint64(call, price.RAMMBSecond)
	call = binary.LittleEndian.AppendUint64(call, price.StorageGBSecond)
	call = binary.LittleEndian.AppendUint64(call, price.NetworkMB)
	schema := make([]byte, 2)
	binary.LittleEndian.PutUint16(schema, meteringSchemaVersion)
	return append(call, schema...)
}

// ErrUnsupportedSettlementKind guards the kind -> call mapping: any
// status/kind value outside the two the design defines must surface as
// an error at the relay's dispatch point, never silently pick a call.
var ErrUnsupportedSettlementKind = errors.New("blockchainbridge: unsupported escrow settlement kind")
