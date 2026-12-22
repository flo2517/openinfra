package blockchainbridge

// Issue #51 slice 1 (design docs/51-streaming-payments-design.md §4):
// the minimal hand-rolled SCALE encoder for pallet-escrow's settlement
// calls. Like registrar.go's existing byte assembly (and every other
// codec in this package), these encoders are deliberately hand-maintained
// copies of the runtime's wire shapes, not generated from metadata: the
// three calls below have fixed-width, compact-free argument lists --
// except for the evidence's workload_id, which is a BoundedVec and so
// carries a SCALE compact length prefix -- so a few dozen lines of
// LittleEndian appends are the whole encoder, and the golden vectors in
// scale_test.go pin the exact bytes against the pallet's own declaration
// order.
//
// The load-bearing correctness anchor is pallet_escrow's
// MeteringSummary (blockchain/pallets/escrow/src/lib.rs). Since issue
// #234 (option A) the pallet verifies the Agent's SHIPPED off-chain
// signature layout -- METERING_DOMAIN ++ be_u32-prefixed workload_id /
// decimal-lease_id strings ++ big-endian integers (agent-api's
// metering_signed_bytes, mirrored by control-plane/internal/metering's
// signing.go) -- NOT a SCALE encoding of the tuple. This encoder's job
// is therefore purely to carry, in the pallet's SCALE wire shape, every
// field the canonical signing layout covers: the pallet reconstructs the
// signed bytes from these fields (metering_signing_payload), so field
// order and values here must match the pallet struct declaration order
// exactly -- an order error is an on-chain rejection, and a value error
// is an InvalidSignature.
//
// Every integer in the tuple is fixed-width little-endian; the only
// compact encoding is the workload_id BoundedVec's length prefix (which
// is why appendCompactUint exists).
//
// Block-number width: the runtime's Block type is
// frame::runtime::types_common::BlockOf (blockchain/runtime/src/lib.rs),
// whose header number type is u32 (verified against polkadot-sdk's
// types_common at implementation time; TestRuntimeBlockNumberIsU32 in
// scale_test.go fails if the runtime's Block alias stops referencing
// BlockOf). The summary's PeriodStart/PeriodEnd are NOT block numbers
// since #234 -- they are the Agent's signed Unix seconds, carried
// verbatim -- but the relay still converts the period to BlockNumbers
// for the escrow_settlements record columns (escrow.go, design §3.3),
// and that converter range-checks against u32 and fails closed, so a
// runtime that ever widens BlockNumber produces a loud conversion error
// rather than silently truncated block numbers -- the same fail-closed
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

	// maxOnchainWorkloadIDLen mirrors pallet_escrow's
	// MeteringSummary.workload_id bound (BoundedVec<u8, ConstU32<64>>,
	// blockchain/pallets/escrow/src/lib.rs). The off-chain proto leaves
	// workload_id an unbounded string; the on-chain contract bounds it at
	// 64 bytes (the UUID-string form every Control Plane workload uses is
	// 36). Enforced here so an over-bound row fails before a transaction
	// is wasted; the chain would reject it at SCALE decode anyway.
	maxOnchainWorkloadIDLen = 64
)

// OnchainMeteringSummary mirrors pallet_escrow's MeteringSummary
// (blockchain/pallets/escrow/src/lib.rs) field for field, in declaration
// order. PeriodStart/PeriodEnd are the Agent's signed Unix seconds (#234)
// -- the exact values the signature covers -- NOT converted block numbers:
// the relay converts the period separately for the settlement record's
// onchain_start/onchain_end columns only (escrow.go, design §3.3). The
// on-chain charge is computed from the signed usage counters, never from
// the period length (design J2).
//
// Since issue #234 (option A) this tuple carries every field the
// pallet's metering_signing_payload reconstructs into the canonical
// off-chain signing layout: the signature the Agent produces for a
// GetUsageSummary response verifies on-chain against it, with no
// translation step on either side.
type OnchainMeteringSummary struct {
	WorkloadID            string
	LeaseID               uint64
	Sequence              uint64
	PeriodStart           uint64
	PeriodEnd             uint64
	MeteringSchemaVersion uint16
	CPUCoreSeconds        uint64
	RAMMBSeconds          uint64
	StorageGBSeconds      uint64
	NetworkEgressMB       uint64
	NetworkIngressMB      uint64
	GPUSeconds            uint64
	// FinalStatement marks the closing statement (ADR-029 Amendment 1):
	// complete_and_payout requires it, stream_settle refuses it.
	FinalStatement bool
	Signature      [64]byte
}

// OnchainPriceSchedule mirrors pallet_escrow's PriceSchedule: the four
// u64 rates committed at fund_escrow time and immutable afterwards.
type OnchainPriceSchedule struct {
	CPUCoreSecond   uint64
	RAMMBSecond     uint64
	StorageGBSecond uint64
	NetworkMB       uint64
}

// meteringSummaryFixedEncodedLength is OnchainMeteringSummary's
// fixed-width SCALE tail: lease u64, sequence u64, period_start u64,
// period_end u64, schema u16, six usage counters (u64 each), the
// final_statement bool, signature [u8; 64]. The workload_id prefix (compact length + bytes) is variable.
const meteringSummaryFixedEncodedLength = 8 + 8 + 8 + 8 + 2 + 8*6 + 1 + 64

// meteringSummaryEncodedLength is OnchainMeteringSummary's full SCALE
// width for a given workload_id. Documented here so callers (and tests)
// can assert the encoder produced exactly the expected width.
func meteringSummaryEncodedLength(workloadID string) int {
	return compactUintEncodedLength(uint64(len(workloadID))) + len(workloadID) +
		meteringSummaryFixedEncodedLength
}

// compactUintEncodedLength is the SCALE compact width of value: 1, 2, 4
// or 8 bytes (the two-low-bit mode selector).
func compactUintEncodedLength(value uint64) int {
	switch {
	case value < 1<<6:
		return 1
	case value < 1<<14:
		return 2
	case value < 1<<30:
		return 4
	default:
		return 8
	}
}

// appendCompactUint appends value to dst SCALE-compact-encoded, the
// framing a BoundedVec's length prefix uses.
func appendCompactUint(dst []byte, value uint64) []byte {
	switch {
	case value < 1<<6:
		return append(dst, byte(value)<<2)
	case value < 1<<14:
		return binary.LittleEndian.AppendUint16(dst, uint16(value)<<2|0x01)
	case value < 1<<30:
		return binary.LittleEndian.AppendUint32(dst, uint32(value)<<2|0x02)
	default:
		return binary.LittleEndian.AppendUint64(dst, value<<2|0x03)
	}
}

// EncodeMeteringSummary SCALE-encodes the summary tuple exactly as
// pallet_escrow declares it: workload_id as compact-length-prefixed
// bytes (BoundedVec), then every remaining field fixed-width
// little-endian in declaration order, signature last.
func EncodeMeteringSummary(summary OnchainMeteringSummary) []byte {
	encoded := make([]byte, 0, meteringSummaryEncodedLength(summary.WorkloadID))
	encoded = appendCompactUint(encoded, uint64(len(summary.WorkloadID)))
	encoded = append(encoded, summary.WorkloadID...)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.LeaseID)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.Sequence)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.PeriodStart)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.PeriodEnd)
	encoded = binary.LittleEndian.AppendUint16(encoded, summary.MeteringSchemaVersion)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.CPUCoreSeconds)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.RAMMBSeconds)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.StorageGBSeconds)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.NetworkEgressMB)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.NetworkIngressMB)
	encoded = binary.LittleEndian.AppendUint64(encoded, summary.GPUSeconds)
	if summary.FinalStatement {
		encoded = append(encoded, 1)
	} else {
		encoded = append(encoded, 0)
	}
	encoded = append(encoded, summary.Signature[:]...)
	return encoded
}

// validateSettlementSummary applies the checks both settlement-call
// encoders share: the evidence lease_id must name the call's lease
// (the pallet rejects LeaseIdMismatch otherwise), and the workload_id
// must fit the pallet's BoundedVec bound (SCALE decode would reject an
// over-bound tuple; failing here is cheaper and names the evidence).
func validateSettlementSummary(leaseID uint64, summary OnchainMeteringSummary) error {
	if summary.LeaseID != leaseID {
		return fmt.Errorf(
			"evidence lease_id %d does not match the call's lease_id %d (pallet-escrow would reject LeaseIdMismatch)",
			summary.LeaseID, leaseID,
		)
	}
	if len(summary.WorkloadID) == 0 || len(summary.WorkloadID) > maxOnchainWorkloadIDLen {
		return fmt.Errorf(
			"evidence workload_id is %d bytes; pallet-escrow bounds it to 1..=%d (issue #234)",
			len(summary.WorkloadID), maxOnchainWorkloadIDLen,
		)
	}
	return nil
}

// EncodeStreamSettleCall builds pallet-escrow's stream_settle call bytes
// (call index 8): the call envelope [pallet, call] followed by its
// arguments in declaration order -- lease_id u64 then the evidence
// tuple. Direct-signed-call submission (design J6) passes these bytes to
// Registrar.submitSigned unwrapped: stream_settle is ensure_signed, so
// the bridge account is the origin, not a sudo wrapper.
func EncodeStreamSettleCall(leaseID uint64, summary OnchainMeteringSummary) ([]byte, error) {
	if err := validateSettlementSummary(leaseID, summary); err != nil {
		return nil, err
	}
	call := []byte{escrowPalletIndex, streamSettleCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	return append(call, EncodeMeteringSummary(summary)...), nil
}

// EncodeCompleteAndPayoutCall builds pallet-escrow's complete_and_payout
// call bytes (call index 1) -- the terminal settlement call, same
// argument shape as stream_settle.
func EncodeCompleteAndPayoutCall(leaseID uint64, summary OnchainMeteringSummary) ([]byte, error) {
	if err := validateSettlementSummary(leaseID, summary); err != nil {
		return nil, err
	}
	call := []byte{escrowPalletIndex, completeAndPayoutCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	return append(call, EncodeMeteringSummary(summary)...), nil
}

// OnchainUsageLimits mirrors pallet-escrow's UsageLimits (ADR-029 Amendment
// 1): the most one second of chain time can be billed. For a scheduled lease
// the chain requires the CPU, RAM and storage figures to equal the lease's
// committed resources. NetworkMBPerSecond covers egress and ingress together.
type OnchainUsageLimits struct {
	CPUMillicores      uint32
	RAMMB              uint64
	StorageGB          uint64
	NetworkMBPerSecond uint64
}

// EncodeFundEscrowCall builds pallet-escrow's fund_escrow call bytes
// (call index 0): lease_id u64, provider AccountId [u8;32], max_charge
// u64, price PriceSchedule (four u64s), metering_schema_version u16, limits
// UsageLimits (u32 then three u64s).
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
	limits OnchainUsageLimits,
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
	call = append(call, schema...)
	call = binary.LittleEndian.AppendUint32(call, limits.CPUMillicores)
	call = binary.LittleEndian.AppendUint64(call, limits.RAMMB)
	call = binary.LittleEndian.AppendUint64(call, limits.StorageGB)
	return binary.LittleEndian.AppendUint64(call, limits.NetworkMBPerSecond)
}

// ErrUnsupportedSettlementKind guards the kind -> call mapping: any
// status/kind value outside the two the design defines must surface as
// an error at the relay's dispatch point, never silently pick a call.
var ErrUnsupportedSettlementKind = errors.New("blockchainbridge: unsupported escrow settlement kind")
