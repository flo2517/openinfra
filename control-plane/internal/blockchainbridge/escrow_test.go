package blockchainbridge

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// encodeTestEscrowRecord builds the SCALE bytes of an EscrowRecord in
// pallet-escrow's declaration order, for decoder tests.
func encodeTestEscrowRecord(t *testing.T, mutate func(*[]byte)) []byte {
	t.Helper()
	record := make([]byte, 0, 160)
	record = append(record, bytes.Repeat([]byte{0xAA}, 32)...) // payer
	record = append(record, bytes.Repeat([]byte{0xBB}, 32)...) // provider
	u64 := func(value uint64) {
		buf := make([]byte, 8)
		binary.LittleEndian.PutUint64(buf, value)
		record = append(record, buf...)
	}
	u32 := func(value uint32) {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, value)
		record = append(record, buf...)
	}
	u64(42) // lease_id
	u64(1_000_000)
	u64(1)                              // price cpu
	u64(2)                              // price ram
	u64(3)                              // price storage
	u64(4)                              // price network
	record = append(record, 0x01, 0x00) // schema u16
	u64(7)                              // last_evidence_sequence
	record = append(record, escrowStateFunded)
	u32(123)                      // funded_at
	record = append(record, 0x00) // settled_at None
	record = append(record, 0x00) // disputed_once false
	u64(500)                      // cumulative_charged
	u64(456)                      // last_period_end (Unix seconds since #234)
	record = append(record, 0x01) // last_period_end_block Some (ADR-047 Am.2 §2)
	u32(455)
	record = append(record, 0x01) // last_streamed_at Some
	u32(789)
	if mutate != nil {
		mutable := record
		mutate(&mutable)
		record = mutable
	}
	return record
}

func TestDecodeEscrowRecord(t *testing.T) {
	escrow, err := decodeEscrowRecord(encodeTestEscrowRecord(t, nil))
	if err != nil {
		t.Fatalf("decodeEscrowRecord: %v", err)
	}
	if escrow.LeaseID != 42 || escrow.MaxCharge != 1_000_000 {
		t.Fatalf("lease/max_charge = %d/%d", escrow.LeaseID, escrow.MaxCharge)
	}
	if escrow.Price != (OnchainPriceSchedule{CPUCoreSecond: 1, RAMMBSecond: 2, StorageGBSecond: 3, NetworkMB: 4}) {
		t.Fatalf("price = %+v", escrow.Price)
	}
	if escrow.MeteringSchemaVersion != 1 || escrow.LastEvidenceSequence != 7 {
		t.Fatalf("schema/last_sequence = %d/%d", escrow.MeteringSchemaVersion, escrow.LastEvidenceSequence)
	}
	if escrow.State != escrowStateFunded || escrow.FundedAt != 123 {
		t.Fatalf("state/funded_at = %d/%d", escrow.State, escrow.FundedAt)
	}
	if escrow.SettledAt != nil || escrow.DisputedOnce {
		t.Fatalf("settled_at/disputed_once = %v/%v", escrow.SettledAt, escrow.DisputedOnce)
	}
	if escrow.CumulativeCharged != 500 || escrow.LastPeriodEnd != 456 {
		t.Fatalf("cumulative/last_period_end = %d/%d", escrow.CumulativeCharged, escrow.LastPeriodEnd)
	}
	// ADR-047 Amendment 2 §2 (issue #231 slice 3): the block-number
	// counterpart, read between last_period_end and last_streamed_at --
	// exactly where the Rust struct declares it.
	if escrow.LastPeriodEndBlock == nil || *escrow.LastPeriodEndBlock != 455 {
		t.Fatalf("last_period_end_block = %v", escrow.LastPeriodEndBlock)
	}
	if escrow.LastStreamedAt == nil || *escrow.LastStreamedAt != 789 {
		t.Fatalf("last_streamed_at = %v", escrow.LastStreamedAt)
	}
	if escrow.stateName() != "Funded" {
		t.Fatalf("stateName = %s", escrow.stateName())
	}
}

func TestDecodeEscrowRecordRejectsMalformed(t *testing.T) {
	cases := map[string]func(*[]byte){
		"truncated":     func(record *[]byte) { *record = (*record)[:len(*record)-1] },
		"extra bytes":   func(record *[]byte) { *record = append(*record, 0x00) },
		"bad option":    func(record *[]byte) { (*record)[127] = 0x02 }, // settled_at Option prefix
		"non-bool flag": func(record *[]byte) { (*record)[128] = 0x02 }, // disputed_once
		"empty":         func(record *[]byte) { *record = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeEscrowRecord(encodeTestEscrowRecord(t, mutate)); err == nil {
				t.Fatalf("malformed record (%s) decoded without error", name)
			}
		})
	}
}

func TestEscrowStorageKey(t *testing.T) {
	key := escrowStorageKey(42)
	decoded, err := hex.DecodeString(key[2:])
	if err != nil {
		t.Fatalf("storage key is not hex: %v", err)
	}
	if len(decoded) != 16+16+16+8 {
		t.Fatalf("key length = %d, want 56 (twox128 ×2 + blake2_128 + u64 key)", len(decoded))
	}
	leaseBytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(leaseBytes, 42)
	digest, err := blake2b.New(16, nil)
	if err != nil {
		t.Fatalf("blake2b: %v", err)
	}
	if _, err := digest.Write(leaseBytes); err != nil {
		t.Fatalf("blake2b write: %v", err)
	}
	sum := digest.Sum(nil)
	wantPrefix := append(twox128([]byte("Escrow")), twox128([]byte("Escrows"))...)
	wantPrefix = append(wantPrefix, sum...)
	wantPrefix = append(wantPrefix, leaseBytes...)
	if !bytes.Equal(decoded, wantPrefix) {
		t.Fatalf("escrow storage key mismatch:\ngot  %x\nwant %x", decoded, wantPrefix)
	}
}
