package blockchainbridge

import (
	"bytes"
	"encoding/binary"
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
// MeteringSummary): every integer fixed-width little-endian, six usage
// counters, u16 schema, trailing 64-byte signature.
var goldenSummary = OnchainMeteringSummary{
	LeaseID:               0x0102030405060708,
	Sequence:              11,
	PeriodStart:           1000,
	PeriodEnd:             2000,
	CPUCoreSeconds:        0x0A0B0C0D0E0F1011,
	RAMMBSeconds:          1,
	StorageGBSeconds:      2,
	NetworkEgressMB:       3,
	NetworkIngressMB:      4,
	GPUSeconds:            5,
	MeteringSchemaVersion: 7,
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
// goldenSummary: 138 bytes = 8+8+4+4+6*8+2+64.
var goldenSummaryEncoding = []byte{
	0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // lease_id 0x0102030405060708 LE
	0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // sequence 11
	0xe8, 0x03, 0x00, 0x00, // period_start 1000
	0xd0, 0x07, 0x00, 0x00, // period_end 2000
	0x11, 0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, // cpu_core_seconds
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ram_mb_seconds
	0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // storage_gb_seconds
	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // network_egress_mb
	0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // network_ingress_mb
	0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // gpu_seconds
	0x07, 0x00, // metering_schema_version u16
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
	if len(encoded) != meteringSummaryEncodedLength {
		t.Fatalf("encoded length = %d, want %d", len(encoded), meteringSummaryEncodedLength)
	}
	if !bytes.Equal(encoded, goldenSummaryEncoding) {
		t.Fatalf("golden vector mismatch:\ngot  %x\nwant %x", encoded, goldenSummaryEncoding)
	}
}

// TestEncodeMeteringSummarySigningPayloadPrefix pins the relationship
// the pallet's verification depends on: metering_signing_payload
// (blockchain/pallets/escrow/src/lib.rs) encodes the tuple's first
// eleven fields -- exactly this encoder's output minus the trailing
// 64-byte signature -- so the bytes an off-chain signer must cover and
// the bytes the chain verifies are the same prefix, field for field.
func TestEncodeMeteringSummarySigningPayloadPrefix(t *testing.T) {
	encoded := EncodeMeteringSummary(goldenSummary)
	payload := encoded[:len(encoded)-64]
	if len(payload) != 8+8+4+4+8*6+2 {
		t.Fatalf("signing payload length = %d, want 74", len(payload))
	}
	// The payload must equal the golden vector minus its signature tail.
	if !bytes.Equal(payload, goldenSummaryEncoding[:len(goldenSummaryEncoding)-64]) {
		t.Fatalf("signing payload prefix does not match the golden vector:\ngot  %x\nwant %x",
			payload, goldenSummaryEncoding[:len(goldenSummaryEncoding)-64])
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
	if len(call) != 2+8+meteringSummaryEncodedLength {
		t.Fatalf("call length = %d, want %d", len(call), 2+8+meteringSummaryEncodedLength)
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
	}, 1)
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
// SlotDuration to MinimumPeriodTimesTwo over a ConstU64 MinimumPeriod
// (in milliseconds), and 2 × MinimumPeriod must equal the converter's
// slot constant. Changing either side without the other fails here
// instead of silently skewing every unix -> block conversion.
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
	minimumPeriod := regexp.MustCompile(`MinimumPeriod = frame::traits::ConstU64<([\d_]+)>`).FindSubmatch(contents)
	if minimumPeriod == nil {
		t.Fatalf("could not find pallet_timestamp's MinimumPeriod = ConstU64<N> in %s", path)
	}
	millis, err := strconv.Atoi(strings.ReplaceAll(string(minimumPeriod[1]), "_", ""))
	if err != nil {
		t.Fatalf("parse MinimumPeriod %q: %v", minimumPeriod[1], err)
	}
	slotDuration := regexp.MustCompile(`type SlotDuration = pallet_aura::MinimumPeriodTimesTwo<Runtime>`)
	if !slotDuration.Match(contents) {
		t.Fatalf("%s no longer wires pallet-aura's SlotDuration to MinimumPeriodTimesTwo; "+
			"re-derive auraSlotSeconds in control-plane/internal/blockchainbridge/escrow.go", path)
	}
	if int64(millis)*2/1000 != auraSlotSeconds {
		t.Fatalf("runtime MinimumPeriod %d ms × 2 = %d s, but auraSlotSeconds = %d -- update the constant",
			millis, int64(millis)*2/1000, auraSlotSeconds)
	}
}

// TestEncodeMeteringSummaryFieldOrder pins each counter to its own
// offset independently of the full golden vector, so a future field
// reorder shows up as one precise failure instead of a whole-vector
// diff.
func TestEncodeMeteringSummaryFieldOrder(t *testing.T) {
	encoded := EncodeMeteringSummary(goldenSummary)
	checks := []struct {
		name   string
		offset int
		value  uint64
	}{
		{"lease_id", 0, goldenSummary.LeaseID},
		{"sequence", 8, goldenSummary.Sequence},
		{"cpu_core_seconds", 24, goldenSummary.CPUCoreSeconds},
		{"ram_mb_seconds", 32, goldenSummary.RAMMBSeconds},
		{"storage_gb_seconds", 40, goldenSummary.StorageGBSeconds},
		{"network_egress_mb", 48, goldenSummary.NetworkEgressMB},
		{"network_ingress_mb", 56, goldenSummary.NetworkIngressMB},
		{"gpu_seconds", 64, goldenSummary.GPUSeconds},
	}
	for _, check := range checks {
		if got := binary.LittleEndian.Uint64(encoded[check.offset : check.offset+8]); got != check.value {
			t.Fatalf("%s at offset %d = %d, want %d", check.name, check.offset, got, check.value)
		}
	}
	if got := binary.LittleEndian.Uint32(encoded[16:20]); got != goldenSummary.PeriodStart {
		t.Fatalf("period_start = %d, want %d", got, goldenSummary.PeriodStart)
	}
	if got := binary.LittleEndian.Uint32(encoded[20:24]); got != goldenSummary.PeriodEnd {
		t.Fatalf("period_end = %d, want %d", got, goldenSummary.PeriodEnd)
	}
	if got := binary.LittleEndian.Uint16(encoded[72:74]); uint64(got) != uint64(goldenSummary.MeteringSchemaVersion) {
		t.Fatalf("metering_schema_version = %d, want %d", got, goldenSummary.MeteringSchemaVersion)
	}
	if !bytes.Equal(encoded[74:], goldenSummary.Signature[:]) {
		t.Fatal("signature is not the trailing 64 bytes")
	}
	if uint64(len(encoded)) != uint64(meteringSummaryEncodedLength) || meteringSummaryEncodedLength != 138 {
		t.Fatalf("encoded length = %d; the tuple must be 138 bytes (8+8+4+4+48+2+64)", len(encoded))
	}
}
