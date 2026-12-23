package blockchainbridge

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

func TestUnixSecondsToBlockNumberAnchorAndSlots(t *testing.T) {
	anchor := finalizedAnchor{blockNumber: 1000, timestamp: time.Unix(1_700_000_000, 0).UTC()}
	cases := []struct {
		name string
		ts   int64
		want uint32
	}{
		{"exactly at the anchor", anchor.timestamp.Unix(), 1000},
		{"one slot after", anchor.timestamp.Unix() + 3, 1001},
		{"two slots after", anchor.timestamp.Unix() + 6, 1002},
		{"mid-slot rounds down (floor)", anchor.timestamp.Unix() + 5, 1001},
		{"one slot before", anchor.timestamp.Unix() - 3, 999},
		{"pre-anchor non-multiple floors away from zero", anchor.timestamp.Unix() - 1, 999},
		{"pre-anchor exact multiple", anchor.timestamp.Unix() - 6, 998},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := unixSecondsToBlockNumber(anchor, tc.ts)
			if err != nil {
				t.Fatalf("unixSecondsToBlockNumber(%d): %v", tc.ts, err)
			}
			if got != tc.want {
				t.Fatalf("block(%d) = %d, want %d", tc.ts, got, tc.want)
			}
		})
	}
}

func TestUnixSecondsToBlockNumberFailsClosed(t *testing.T) {
	anchor := finalizedAnchor{blockNumber: 10, timestamp: time.Unix(1_700_000_000, 0).UTC()}
	if _, err := unixSecondsToBlockNumber(anchor, -1); err == nil {
		t.Fatal("negative timestamp accepted")
	}
	// Far enough in the past that the linear map lands below genesis.
	if _, err := unixSecondsToBlockNumber(anchor, anchor.timestamp.Unix()-1000*3); err == nil {
		t.Fatal("pre-genesis block number accepted")
	}
	// Beyond u32: ~136 years of 3s slots past the anchor.
	future := anchor.timestamp.Unix() + int64((uint64(math.MaxUint32)+100)*3)
	if _, err := unixSecondsToBlockNumber(anchor, future); err == nil {
		t.Fatal("block number beyond u32 accepted")
	}
}

func TestConvertSettlementPeriodBounds(t *testing.T) {
	anchor := finalizedAnchor{blockNumber: 0, timestamp: time.Unix(1_700_000_000, 0).UTC()}
	start, end, err := convertSettlementPeriod(anchor, anchor.timestamp, anchor.timestamp.Add(3600*time.Second))
	if err != nil {
		t.Fatalf("one-hour period: %v", err)
	}
	if start != 0 || end != 1200 {
		t.Fatalf("converted [%d, %d], want [0, 1200] (3600s / 3s slots)", start, end)
	}

	// Span beyond EscrowMaxMeteringPeriod (14,400 blocks = 43,200 s at
	// 3 s slots): a period whose converted span crosses the bound must
	// be rejected before any transaction is wasted. 43,204 s floors to
	// 14,401 blocks; 43,201 s still floors to exactly 14,400.
	_, _, err = convertSettlementPeriod(anchor, anchor.timestamp, anchor.timestamp.Add(43_204*time.Second))
	if err == nil {
		t.Fatal("period spanning more than EscrowMaxMeteringPeriod accepted")
	}
	// Exactly at the bound is accepted.
	if _, _, err := convertSettlementPeriod(anchor, anchor.timestamp, anchor.timestamp.Add(43_200*time.Second)); err != nil {
		t.Fatalf("period exactly at EscrowMaxMeteringPeriod rejected: %v", err)
	}
}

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

func TestSettlementRelayConfigDefaults(t *testing.T) {
	cfg, err := SettlementRelayConfig{}.withDefaults()
	if err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if cfg.PollInterval != defaultSettlementPollInterval || cfg.RowDeadline != defaultSettlementRowDeadline ||
		cfg.StaleAfter != defaultSettlementStaleAfter || cfg.Backoff != defaultSettlementBackoff ||
		cfg.MaxAttempts != defaultSettlementMaxAttempts || cfg.MaxInFlight != defaultSettlementMaxInFlight {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if _, err := (SettlementRelayConfig{StaleAfter: time.Minute, RowDeadline: 2 * time.Minute}).withDefaults(); err == nil {
		t.Fatal("StaleAfter <= RowDeadline accepted")
	}
	if _, err := (SettlementRelayConfig{MaxAttempts: -1}).withDefaults(); err == nil {
		t.Fatal("negative MaxAttempts accepted")
	}
	if _, err := (SettlementRelayConfig{PollInterval: -time.Second}).withDefaults(); err == nil {
		t.Fatal("negative PollInterval accepted")
	}
}

func TestGroupSettlementsByLease(t *testing.T) {
	row := func(settlementID string, leaseID int64) claimedSettlement {
		return claimedSettlement{Settlement: EscrowSettlement{SettlementID: settlementID, LeaseID: leaseID}}
	}
	groups := groupSettlementsByLease([]claimedSettlement{
		row("a", 1), row("b", 2), row("c", 1), row("d", 3), row("e", 2),
	})
	if len(groups) != 3 {
		t.Fatalf("group count = %d, want 3", len(groups))
	}
	if groups[0][0].Settlement.SettlementID != "a" || groups[0][1].Settlement.SettlementID != "c" {
		t.Fatalf("lease 1 group lost created_at order: %v", groups[0])
	}
	if groups[1][0].Settlement.SettlementID != "b" || groups[1][1].Settlement.SettlementID != "e" {
		t.Fatalf("lease 2 group lost created_at order: %v", groups[1])
	}
	if len(groups[2]) != 1 || groups[2][0].Settlement.SettlementID != "d" {
		t.Fatalf("lease 3 group wrong: %v", groups[2])
	}
}

func TestBuildOnchainSummary(t *testing.T) {
	settlement := EscrowSettlement{
		SettlementID: "s1", LeaseID: 42, Sequence: 7,
		PeriodStart: time.Unix(1_700_000_000, 0).UTC(),
		PeriodEnd:   time.Unix(1_700_003_600, 0).UTC(),
	}
	signature := bytes.Repeat([]byte{0x5A}, 64)
	evidence := settlementEvidence{
		WorkloadID: "22222222-2222-2222-2222-222222222222",
		LeaseID:    42, Sequence: 7, Signature: signature,
		CPUCoreSeconds: 10, RAMMBSeconds: 20, StorageGBSeconds: 30,
		NetworkEgressMB: 5, NetworkIngressMB: 6, GPUSeconds: 0,
		MeteringSchemaVersion: 1,
	}
	summary, err := buildOnchainSummary(settlement, evidence)
	if err != nil {
		t.Fatalf("buildOnchainSummary: %v", err)
	}
	// #234: the summary carries the signed fields verbatim -- the
	// workload_id and the Agent's Unix-second period, not converted block
	// numbers -- so the pallet can reconstruct the canonical signing bytes.
	if summary.WorkloadID != evidence.WorkloadID || summary.LeaseID != 42 || summary.Sequence != 7 ||
		summary.PeriodStart != 1_700_000_000 || summary.PeriodEnd != 1_700_003_600 {
		t.Fatalf("summary identity wrong: %+v", summary)
	}
	if summary.CPUCoreSeconds != 10 || summary.NetworkIngressMB != 6 || summary.MeteringSchemaVersion != 1 {
		t.Fatalf("summary counters wrong: %+v", summary)
	}
	if summary.Signature != [64]byte(func() (arr [64]byte) { copy(arr[:], signature); return arr }()) {
		t.Fatal("summary signature wrong")
	}

	// ADR-029 Amendment 1: the signed final flag travels with the closing
	// call, and only with it.
	closing := settlement
	closing.Kind = settlementKindTerminal
	finalEvidence := evidence
	finalEvidence.FinalStatement = true
	if closed, err := buildOnchainSummary(closing, finalEvidence); err != nil || !closed.FinalStatement {
		t.Fatalf("final statement for a terminal settlement: summary=%+v err=%v", closed, err)
	}
	if _, err := buildOnchainSummary(closing, evidence); err == nil {
		t.Fatal("periodic statement accepted for a terminal settlement")
	}
	if _, err := buildOnchainSummary(settlement, finalEvidence); err == nil {
		t.Fatal("final statement accepted for a stream settlement")
	}

	// Every rejection path fails closed.
	reject := func(name string, settlement EscrowSettlement, evidence settlementEvidence) {
		t.Run(name, func(t *testing.T) {
			if _, err := buildOnchainSummary(settlement, evidence); err == nil {
				t.Fatalf("%s accepted", name)
			}
		})
	}
	leaseMismatch := evidence
	leaseMismatch.LeaseID = 43
	reject("lease mismatch", settlement, leaseMismatch)
	sequenceMismatch := evidence
	sequenceMismatch.Sequence = 8
	reject("sequence mismatch", settlement, sequenceMismatch)
	shortSignature := evidence
	shortSignature.Signature = signature[:63]
	reject("short signature", settlement, shortSignature)
	bigSchema := evidence
	bigSchema.MeteringSchemaVersion = 70000
	reject("schema version beyond u16", settlement, bigSchema)
	negativeCounter := evidence
	negativeCounter.CPUCoreSeconds = -1
	reject("negative counter", settlement, negativeCounter)
	emptyWorkload := evidence
	emptyWorkload.WorkloadID = ""
	reject("empty workload_id", settlement, emptyWorkload)
	overBoundWorkload := evidence
	overBoundWorkload.WorkloadID = strings.Repeat("a", maxOnchainWorkloadIDLen+1)
	reject("workload_id beyond the pallet's bound", settlement, overBoundWorkload)
	negativePeriod := settlement
	negativePeriod.PeriodStart = time.Unix(-1, 0).UTC()
	reject("pre-epoch period", negativePeriod, evidence)
	invertedPeriod := settlement
	invertedPeriod.PeriodStart = time.Unix(1_700_003_600, 0).UTC()
	invertedPeriod.PeriodEnd = time.Unix(1_700_000_000, 0).UTC()
	reject("inverted period", invertedPeriod, evidence)
}

func TestEncodeSettlementCallKindDispatch(t *testing.T) {
	summary := goldenSummary
	if _, err := encodeSettlementCall(settlementKindStream, summary.LeaseID, summary); err != nil {
		t.Fatalf("stream kind: %v", err)
	}
	if _, err := encodeSettlementCall(settlementKindTerminal, summary.LeaseID, summary); err != nil {
		t.Fatalf("terminal kind: %v", err)
	}
	_, err := encodeSettlementCall("nonsense", summary.LeaseID, summary)
	if !errors.Is(err, ErrUnsupportedSettlementKind) {
		t.Fatalf("unknown kind error = %v, want ErrUnsupportedSettlementKind", err)
	}
}
