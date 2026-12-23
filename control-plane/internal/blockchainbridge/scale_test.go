package blockchainbridge

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// goldenSummary is the fixture every SCALE golden vector below encodes.
// The expected byte strings are hand-computed from the pallet's
// declaration order (blockchain/pallets/escrow/src/lib.rs,
// MeteringSummary, #234's layout): workload_id as a compact-length-
// prefixed byte string, then every integer fixed-width little-endian in
// declaration order -- lease, sequence, the two Unix-second period
// endpoints, u16 schema, six usage counters, the final_statement bool,
// trailing 64-byte signature.
var goldenSummary = OnchainMeteringSummary{
	WorkloadID:            "22222222-2222-2222-2222-222222222222",
	LeaseID:               0x0102030405060708,
	Sequence:              11,
	PeriodStart:           1000,
	PeriodEnd:             2000,
	MeteringSchemaVersion: 7,
	CPUCoreSeconds:        0x0A0B0C0D0E0F1011,
	RAMMBSeconds:          1,
	StorageGBSeconds:      2,
	NetworkEgressMB:       3,
	NetworkIngressMB:      4,
	GPUSeconds:            5,
	Signature:             goldenSignature(),
}

func goldenSignature() [64]byte {
	var signature [64]byte
	for index := range signature {
		signature[index] = byte(index)
	}
	return signature
}

// goldenSummaryEncoding is the hand-computed SCALE encoding of
// goldenSummary: 184 bytes = 1 (compact(36)) + 36 (workload_id) +
// 8+8+8+8 (lease, sequence, period_start, period_end) + 2 (schema) +
// 6*8 (counters) + 1 (final_statement) + 64 (signature).
var goldenSummaryEncoding = []byte{
	0x90, // compact(36): workload_id's SCALE length prefix
	// workload_id "22222222-2222-2222-2222-222222222222"
	0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, // "22222222"
	0x2d, 0x32, 0x32, 0x32, 0x32, // "-2222"
	0x2d, 0x32, 0x32, 0x32, 0x32, // "-2222"
	0x2d, 0x32, 0x32, 0x32, 0x32, // "-2222"
	0x2d, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, // "-222222222222"
	0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // lease_id 0x0102030405060708 LE
	0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // sequence 11
	0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // period_start 1000 (u64, Unix seconds)
	0xd0, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // period_end 2000 (u64, Unix seconds)
	0x07, 0x00, // metering_schema_version u16
	0x11, 0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, // cpu_core_seconds
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ram_mb_seconds
	0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // storage_gb_seconds
	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // network_egress_mb
	0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // network_ingress_mb
	0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // gpu_seconds
	0x00, // final_statement false
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, // signature [u8; 64]
}

func TestEncodeMeteringSummaryGoldenVector(t *testing.T) {
	encoded := EncodeMeteringSummary(goldenSummary)
	if len(encoded) != meteringSummaryEncodedLength(goldenSummary.WorkloadID) {
		t.Fatalf("encoded length = %d, want %d", len(encoded),
			meteringSummaryEncodedLength(goldenSummary.WorkloadID))
	}
	if !bytes.Equal(encoded, goldenSummaryEncoding) {
		t.Fatalf("golden vector mismatch:\ngot  %x\nwant %x", encoded, goldenSummaryEncoding)
	}
}

// TestCanonicalSigningBytesMatchTheOffChainFixture pins the byte layout
// the pallet reconstructs and verifies (#234) against the same
// cross-language fixture hex agent-api's
// metering_signed_bytes_are_a_pinned_cross_language_fixture and
// control-plane/internal/metering/signing_test.go carry: the on-chain
// signature-verification message is the off-chain canonical bytes --
// METERING_DOMAIN ++ be_u32-prefixed workload_id / decimal-lease_id
// strings ++ big-endian integers -- NOT this package's SCALE encoding.
// The SCALE tuple's only job is to carry every field that layout covers,
// in the pallet's declaration order; this test is the drift guard that
// keeps the two understandings honest.
func TestCanonicalSigningBytesMatchTheOffChainFixture(t *testing.T) {
	summary := OnchainMeteringSummary{
		WorkloadID:            "22222222-2222-2222-2222-222222222222",
		LeaseID:               42,
		Sequence:              7,
		PeriodStart:           1_700_000_000,
		PeriodEnd:             1_700_003_600,
		MeteringSchemaVersion: 1,
		CPUCoreSeconds:        3600,
		RAMMBSeconds:          16_384_000,
		StorageGBSeconds:      100,
		NetworkEgressMB:       512,
		NetworkIngressMB:      256,
		GPUSeconds:            0,
	}
	const wantHex = "6f70656e696e6672612d6d65746572696e672d7632000000002432323232323232322d323232322d323232322d323232322d3232323232323232323232320000000234320000000000000007000000006553f100000000006553ff10000000010000000000000e100000000000fa0000000000000000006400000000000002000000000000000100000000000000000000"

	// Built exactly the way the pallet's metering_signing_payload builds
	// it from this tuple (the mirror of agent-api's metering_signed_bytes
	// and internal/metering's signedBytes).
	var signed []byte
	signed = append(signed, "openinfra-metering-v2\x00"...)
	signed = binary.BigEndian.AppendUint32(signed, uint32(len(summary.WorkloadID)))
	signed = append(signed, summary.WorkloadID...)
	leaseIDString := strconv.FormatUint(summary.LeaseID, 10)
	signed = binary.BigEndian.AppendUint32(signed, uint32(len(leaseIDString)))
	signed = append(signed, leaseIDString...)
	signed = binary.BigEndian.AppendUint64(signed, summary.Sequence)
	signed = binary.BigEndian.AppendUint64(signed, summary.PeriodStart)
	signed = binary.BigEndian.AppendUint64(signed, summary.PeriodEnd)
	signed = binary.BigEndian.AppendUint32(signed, uint32(summary.MeteringSchemaVersion))
	for _, counter := range [6]uint64{
		summary.CPUCoreSeconds, summary.RAMMBSeconds, summary.StorageGBSeconds,
		summary.NetworkEgressMB, summary.NetworkIngressMB, summary.GPUSeconds,
	} {
		signed = binary.BigEndian.AppendUint64(signed, counter)
	}
	signed = append(signed, 0) // final_statement: false
	if got := hex.EncodeToString(signed); got != wantHex {
		t.Fatalf("canonical signing bytes drifted from the pinned cross-language "+
			"fixture -- update agent-api, internal/metering and this fixture "+
			"together, never alone\ngot  %s\nwant %s", got, wantHex)
	}
}

func TestEncodeStreamSettleCallGoldenVector(t *testing.T) {
	call, err := EncodeStreamSettleCall(goldenSummary.LeaseID, goldenSummary)
	if err != nil {
		t.Fatalf("EncodeStreamSettleCall: %v", err)
	}
	// The call envelope is [pallet 17, call 8] ++ lease_id u64 ++ the
	// full tuple; rebuild the expected bytes explicitly rather than
	// trusting the encoder's own composition.
	want := append([]byte{0x11, 0x08},
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
	)
	want = append(want, goldenSummaryEncoding...)
	if !bytes.Equal(call, want) {
		t.Fatalf("stream_settle call mismatch:\ngot  %x\nwant %x", call, want)
	}
	if len(call) != 2+8+meteringSummaryEncodedLength(goldenSummary.WorkloadID) {
		t.Fatalf("call length = %d, want %d", len(call),
			2+8+meteringSummaryEncodedLength(goldenSummary.WorkloadID))
	}
}

func TestEncodeCompleteAndPayoutCallGoldenVector(t *testing.T) {
	call, err := EncodeCompleteAndPayoutCall(goldenSummary.LeaseID, goldenSummary)
	if err != nil {
		t.Fatalf("EncodeCompleteAndPayoutCall: %v", err)
	}
	want := append([]byte{0x11, 0x01},
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
	)
	want = append(want, goldenSummaryEncoding...)
	if !bytes.Equal(call, want) {
		t.Fatalf("complete_and_payout call mismatch:\ngot  %x\nwant %x", call, want)
	}
}

func TestEncodeEvidenceLeaseMismatchFailsClosed(t *testing.T) {
	mismatched := goldenSummary
	mismatched.LeaseID = 999
	if _, err := EncodeStreamSettleCall(goldenSummary.LeaseID, mismatched); err == nil {
		t.Fatal("stream_settle accepted an evidence lease_id mismatch")
	}
	if _, err := EncodeCompleteAndPayoutCall(goldenSummary.LeaseID, mismatched); err == nil {
		t.Fatal("complete_and_payout accepted an evidence lease_id mismatch")
	}
}

func TestEncodeFundEscrowCallGoldenVector(t *testing.T) {
	var provider [32]byte
	for index := range provider {
		provider[index] = 0x33
	}
	call := EncodeFundEscrowCall(42, provider, 1_000_000, OnchainPriceSchedule{
		CPUCoreSecond: 1, RAMMBSecond: 2, StorageGBSecond: 3, NetworkMB: 4,
	}, 1, OnchainUsageLimits{CPUMillicores: 500, RAMMB: 256, StorageGB: 10, NetworkMBPerSecond: 7})
	want := []byte{
		0x11, 0x00, // pallet-escrow fund_escrow
		0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // lease_id 42
	}
	want = append(want, provider[:]...)
	maxCharge := make([]byte, 8)
	binary.LittleEndian.PutUint64(maxCharge, 1_000_000)
	want = append(want, maxCharge...)
	for _, price := range []uint64{1, 2, 3, 4} {
		encoded := make([]byte, 8)
		binary.LittleEndian.PutUint64(encoded, price)
		want = append(want, encoded...)
	}
	want = append(want, 0x01, 0x00) // metering_schema_version u16
	want = append(want,
		0xf4, 0x01, 0x00, 0x00, // cpu_millicores 500
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ram_mb 256
		0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // storage_gb 10
		0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // network_mb_per_second 7
	)
	if !bytes.Equal(call, want) {
		t.Fatalf("fund_escrow call mismatch:\ngot  %x\nwant %x", call, want)
	}
}

// TestRuntimeBlockNumberIsU32 is the issue #51 slice 1 block-number
// width guard (design §3.3: "the encoder re-verifies this at
// implementation time and fails closed on mismatch"). The runtime's
// Block type must remain types_common's BlockOf, whose header number
// type is u32 (polkadot-sdk's types_common::BlockNumber = u32 -- the
// crate source is outside this repo, so the guard anchors on the
// runtime's own alias line). If the runtime ever rebinds Block to a
// u64-numbered header, this test fails and the converter's u32
// range checks in escrow.go must be re-audited against the new width.
func TestRuntimeBlockNumberIsU32(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not determine this test file's own path via runtime.Caller")
	}
	path := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "blockchain", "runtime", "src", "lib.rs")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	pattern := regexp.MustCompile(`type Block = frame::runtime::types_common::BlockOf<`)
	if !pattern.Match(contents) {
		t.Fatalf("%s no longer defines `type Block = frame::runtime::types_common::BlockOf<...>`; "+
			"the runtime's block-number width may have changed from u32 -- re-audit the u32 "+
			"range checks in unixSecondsToBlockNumber (control-plane/internal/blockchainbridge/escrow.go)", path)
	}
}

// TestAuraSlotDurationMatchesRuntime is the drift guard for
// auraSlotSeconds: the runtime must still wire pallet-aura's
// SlotDuration to MinimumPeriodTimesTwo over a MinimumPeriod of half
// BLOCK_TIME_MS, and BLOCK_TIME_MS must equal the converter's slot
// constant. Changing either side without the other fails here instead
// of silently skewing every unix -> block conversion.
func TestAuraSlotDurationMatchesRuntime(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not determine this test file's own path via runtime.Caller")
	}
	path := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "blockchain", "runtime", "src", "lib.rs")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	blockTime := regexp.MustCompile(`pub const BLOCK_TIME_MS: u64 = ([\d_]+);`).FindSubmatch(contents)
	if blockTime == nil {
		t.Fatalf("could not find BLOCK_TIME_MS in %s", path)
	}
	millis, err := strconv.Atoi(strings.ReplaceAll(string(blockTime[1]), "_", ""))
	if err != nil {
		t.Fatalf("parse BLOCK_TIME_MS %q: %v", blockTime[1], err)
	}
	minimumPeriod := regexp.MustCompile(`MinimumPeriod = frame::traits::ConstU64<\{ BLOCK_TIME_MS / 2 \}>`)
	if !minimumPeriod.Match(contents) {
		t.Fatalf("%s no longer derives pallet_timestamp's MinimumPeriod from BLOCK_TIME_MS; "+
			"re-derive auraSlotSeconds in control-plane/internal/blockchainbridge/escrow.go", path)
	}
	slotDuration := regexp.MustCompile(`type SlotDuration = pallet_aura::MinimumPeriodTimesTwo<Runtime>`)
	if !slotDuration.Match(contents) {
		t.Fatalf("%s no longer wires pallet-aura's SlotDuration to MinimumPeriodTimesTwo; "+
			"re-derive auraSlotSeconds in control-plane/internal/blockchainbridge/escrow.go", path)
	}
	if int64(millis) != auraSlotSeconds*1000 {
		t.Fatalf("runtime BLOCK_TIME_MS = %d, but auraSlotSeconds = %d -- update the constant",
			millis, auraSlotSeconds)
	}
}

// TestEncodeMeteringSummaryFieldOrder pins each field to its own
// offset independently of the full golden vector, so a future field
// reorder shows up as one precise failure instead of a whole-vector
// diff. Offsets follow the #234 declaration order: compact-prefixed
// workload_id (1 + 36 bytes for the golden fixture), then lease,
// sequence, the two u64 Unix-second period endpoints, u16 schema, six
// u64 counters, signature.
func TestEncodeMeteringSummaryFieldOrder(t *testing.T) {
	encoded := EncodeMeteringSummary(goldenSummary)
	if encoded[0] != 0x90 {
		t.Fatalf("workload_id length prefix = %#x, want 0x90 (compact(36))", encoded[0])
	}
	if got := string(encoded[1:37]); got != goldenSummary.WorkloadID {
		t.Fatalf("workload_id at offset 1 = %q, want %q", got, goldenSummary.WorkloadID)
	}
	checks := []struct {
		name   string
		offset int
		value  uint64
	}{
		{"lease_id", 37, goldenSummary.LeaseID},
		{"sequence", 45, goldenSummary.Sequence},
		{"cpu_core_seconds", 71, goldenSummary.CPUCoreSeconds},
		{"ram_mb_seconds", 79, goldenSummary.RAMMBSeconds},
		{"storage_gb_seconds", 87, goldenSummary.StorageGBSeconds},
		{"network_egress_mb", 95, goldenSummary.NetworkEgressMB},
		{"network_ingress_mb", 103, goldenSummary.NetworkIngressMB},
		{"gpu_seconds", 111, goldenSummary.GPUSeconds},
	}
	for _, check := range checks {
		if got := binary.LittleEndian.Uint64(encoded[check.offset : check.offset+8]); got != check.value {
			t.Fatalf("%s at offset %d = %d, want %d", check.name, check.offset, got, check.value)
		}
	}
	if got := binary.LittleEndian.Uint64(encoded[53:61]); got != goldenSummary.PeriodStart {
		t.Fatalf("period_start = %d, want %d", got, goldenSummary.PeriodStart)
	}
	if got := binary.LittleEndian.Uint64(encoded[61:69]); got != goldenSummary.PeriodEnd {
		t.Fatalf("period_end = %d, want %d", got, goldenSummary.PeriodEnd)
	}
	if got := binary.LittleEndian.Uint16(encoded[69:71]); uint64(got) != uint64(goldenSummary.MeteringSchemaVersion) {
		t.Fatalf("metering_schema_version = %d, want %d", got, goldenSummary.MeteringSchemaVersion)
	}
	if !bytes.Equal(encoded[120:], goldenSummary.Signature[:]) {
		t.Fatal("signature is not the trailing 64 bytes")
	}
	if uint64(len(encoded)) != uint64(meteringSummaryEncodedLength(goldenSummary.WorkloadID)) ||
		meteringSummaryEncodedLength(goldenSummary.WorkloadID) != 184 {
		t.Fatalf("encoded length = %d; the tuple must be 184 bytes for a 36-byte "+
			"workload_id (1+36+8+8+8+8+2+48+1+64)", len(encoded))
	}
}

// TestEncodeSettlementCallWorkloadIDBounds pins the pre-submission bound
// check: the pallet's MeteringSummary.workload_id is a
// BoundedVec<u8, ConstU32<64>> (#234), so an empty or over-bound
// workload_id must fail before a transaction is wasted -- the chain would
// reject it at SCALE decode anyway.
func TestEncodeSettlementCallWorkloadIDBounds(t *testing.T) {
	for name, workloadID := range map[string]string{
		"empty":      "",
		"over-bound": strings.Repeat("a", maxOnchainWorkloadIDLen+1),
	} {
		t.Run(name, func(t *testing.T) {
			mismatched := goldenSummary
			mismatched.WorkloadID = workloadID
			if _, err := EncodeStreamSettleCall(goldenSummary.LeaseID, mismatched); err == nil {
				t.Fatal("stream_settle accepted an out-of-bound workload_id")
			}
			if _, err := EncodeCompleteAndPayoutCall(goldenSummary.LeaseID, mismatched); err == nil {
				t.Fatal("complete_and_payout accepted an out-of-bound workload_id")
			}
		})
	}
	// The bound itself (exactly 64 bytes) is accepted.
	atBound := goldenSummary
	atBound.WorkloadID = strings.Repeat("a", maxOnchainWorkloadIDLen)
	if _, err := EncodeStreamSettleCall(goldenSummary.LeaseID, atBound); err != nil {
		t.Fatalf("a workload_id at the bound was rejected: %v", err)
	}
}

// BillingTerms is UsageLimits (u32, then three u64) and funded_at_secs (u64).
func TestDecodeEscrowLimits(t *testing.T) {
	value := binary.LittleEndian.AppendUint32(nil, 500)
	for _, field := range []uint64{256, 10, 7, 1_700_000_000} {
		value = binary.LittleEndian.AppendUint64(value, field)
	}
	got, err := decodeEscrowLimits(value)
	if err != nil {
		t.Fatal(err)
	}
	if want := (OnchainUsageLimits{CPUMillicores: 500, RAMMB: 256, StorageGB: 10, NetworkMBPerSecond: 7}); got != want {
		t.Fatalf("limits %+v, want %+v", got, want)
	}
	if _, err := decodeEscrowLimits(value[:len(value)-1]); err == nil {
		t.Fatal("a short value must be refused")
	}
}
