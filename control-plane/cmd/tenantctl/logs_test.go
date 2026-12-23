package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
)

type logsVector struct {
	GenesisHex       string `json:"genesis_hex"`
	RecipientSeedHex string `json:"recipient_seed_hex"`
	SignerPublicHex  string `json:"signer_public_key_hex"`
	Batches          []struct {
		LeaseID       uint64 `json:"lease_id"`
		Stream        string `json:"stream"`
		FirstSequence uint64 `json:"first_sequence"`
		LastSequence  uint64 `json:"last_sequence"`
		SegmentIDHex  string `json:"segment_id_hex"`
		// Null on a segment's batches that name no predecessor.
		PredecessorSegmentHex *string `json:"predecessor_segment_hex"`
		PredecessorHeadHex    *string `json:"predecessor_head_hex"`
		EnvelopeHex           string  `json:"envelope_hex"`
		DigestHex             string  `json:"digest_hex"`
		SignatureHex          string  `json:"signature_hex"`
	} `json:"batches"`
}

const logsVectorPath = "../../internal/observationbatch/testdata/observation_batch_proto_v2.json"

func loadLogsVector(t *testing.T) (logsVector, *hybridkem.PrivateKey, [32]byte, []byte) {
	t.Helper()
	blob, err := os.ReadFile(logsVectorPath)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v logsVector
	if err := json.Unmarshal(blob, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	seed, _ := hex.DecodeString(v.RecipientSeedHex)
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	var genesis [32]byte
	gb, _ := hex.DecodeString(v.GenesisHex)
	copy(genesis[:], gb)
	signer, _ := hex.DecodeString(v.SignerPublicHex)
	return v, sk, genesis, signer
}

// segmentOf builds a batch's segment from the vector fields.
func segmentOf(t *testing.T, id string, predSegment, predHead *string) observationbatch.Segment {
	t.Helper()
	var seg observationbatch.Segment
	idBytes, _ := hex.DecodeString(id)
	copy(seg.ID[:], idBytes)
	if predSegment != nil && predHead != nil {
		p := observationbatch.Predecessor{}
		ps, _ := hex.DecodeString(*predSegment)
		ph, _ := hex.DecodeString(*predHead)
		copy(p.Segment[:], ps)
		copy(p.Head[:], ph)
		seg.Predecessor = &p
	}
	return seg
}

func (v logsVector) sealed(t *testing.T, i int) observationbatch.Sealed {
	t.Helper()
	b := v.Batches[i]
	stream := observationbatch.StreamStdout
	if b.Stream == "metrics" {
		stream = observationbatch.StreamMetrics
	}
	var s observationbatch.Sealed
	s.Header = observationbatch.Header{LeaseID: b.LeaseID, Stream: stream, FirstSequence: b.FirstSequence, LastSequence: b.LastSequence, Segment: segmentOf(t, b.SegmentIDHex, b.PredecessorSegmentHex, b.PredecessorHeadHex)}
	s.Envelope, _ = hex.DecodeString(b.EnvelopeHex)
	d, _ := hex.DecodeString(b.DigestHex)
	copy(s.Digest[:], d)
	s.Signature, _ = hex.DecodeString(b.SignatureHex)
	return s
}

// The stdout chain of the committed vector: the first batch, then the continuation.
func TestLogsReportsFullCoverageFromTheStart(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	batches := []observationbatch.Sealed{v.sealed(t, 0), v.sealed(t, 2)}
	if err := printVerifiedLogs(&out, sk, genesis, signer, batches, time.Now()); err != nil {
		t.Fatalf("print: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "verified from sequence 0 through 3") {
		t.Fatalf("coverage not reported from the start:\n%s", text)
	}
	if !strings.Contains(text, "not claimed to be complete") {
		t.Fatalf("log completeness must not be claimed:\n%s", text)
	}
}

// Joining mid-stream, with the first batch removed: the reader says what it knows
// and that nothing before is known.
func TestLogsReportsAMidStreamStartingPoint(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	if err := printVerifiedLogs(&out, sk, genesis, signer, []observationbatch.Sealed{v.sealed(t, 2)}, time.Now()); err != nil {
		t.Fatalf("print: %v", err)
	}
	if !strings.Contains(out.String(), "verified from sequence 3, nothing known before it") {
		t.Fatalf("mid-stream coverage not reported:\n%s", out.String())
	}
}

// A batch that fails the chain stops the read and is returned as an error.
func TestLogsStopsAtABrokenLink(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	// The continuation first, then the first batch: the second is out of order.
	err := printVerifiedLogs(&out, sk, genesis, signer, []observationbatch.Sealed{v.sealed(t, 0), v.sealed(t, 0)}, time.Now())
	if err == nil {
		t.Fatal("a replayed batch must stop the read with an error")
	}
}

func TestReadSealedBatchesFiltersByLeaseAndStream(t *testing.T) {
	v, _, _, _ := loadLogsVector(t)
	dir := t.TempDir()
	for i := range v.Batches {
		blob, err := observationbatch.MarshalSealed(v.sealed(t, i))
		if err != nil {
			t.Fatalf("marshal %d: %v", i, err)
		}
		name := filepath.Join(dir, "batch-"+string(rune('a'+i))+".sealed")
		if err := os.WriteFile(name, blob, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	stdout, err := readSealedBatches(dir, 42, observationbatch.StreamStdout)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(stdout) != 2 || stdout[0].Header.FirstSequence != 0 || stdout[1].Header.FirstSequence != 3 {
		t.Fatalf("stdout batches = %d, want the two stdout batches in sequence order", len(stdout))
	}
	other, err := readSealedBatches(dir, 7, observationbatch.StreamStdout)
	if err != nil || len(other) != 0 {
		t.Fatalf("another lease returned %d batches, err %v", len(other), err)
	}
}

// The object name prefix is what the sink's layout promises: lease, then stream.
func TestObservationObjectPrefix(t *testing.T) {
	if got := observationObjectPrefix(42, "stdout"); got != "observation/42/stdout/" {
		t.Fatalf("prefix = %q", got)
	}
}

// The committed vector (written by the Rust Agent's write_go_vector) declares sequence 1
// as a gap in its first batch. The reader must say so, with the same counts.
func TestLogsReportsTheDeclaredGapOfTheSharedVector(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	report, err := reportVerifiedLogs(&out, &out, sk, genesis, signer, []observationbatch.Sealed{v.sealed(t, 0), v.sealed(t, 2)}, time.Now(), false)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	want := "declared gap: sequences 1 through 1 were not recorded (1 records, 4 bytes dropped)"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("declared gap not reported; want %q in:\n%s", want, out.String())
	}
	if len(report.Gaps) != 1 || report.Gaps[0].FirstSequence != 1 || report.Gaps[0].DroppedBytes != 4 {
		t.Fatalf("report gaps = %+v", report.Gaps)
	}
	if !strings.Contains(out.String(), "no closing record") {
		t.Fatalf("a stream without a closing record must say so:\n%s", out.String())
	}
}

// --strict: a declared gap is exit 3, and a stream with no closing record is exit 4.
func TestStrictExitCodesSeparateGapsFromAnOpenStream(t *testing.T) {
	gapped := logReport{Gaps: []observationbatch.Gap{{FirstSequence: 1, LastSequence: 1}}}
	var ec exitCodeError
	if err := gapped.strictError(); !errors.As(err, &ec) || ec.code != 3 {
		t.Fatalf("a declared gap must exit 3, got %v", err)
	}
	open := logReport{}
	if err := open.strictError(); !errors.As(err, &ec) || ec.code != 4 {
		t.Fatalf("no closing record must exit 4, got %v", err)
	}
	closed := logReport{ClosingRecord: true}
	if err := closed.strictError(); err != nil {
		t.Fatalf("a complete stream must pass --strict, got %v", err)
	}
}

// A payload with a newline and an escape sequence cannot print a line of the report,
// and the report goes to its own writer, so it is never mixed with the records.
func TestPayloadCannotForgeOrHideAReportLine(t *testing.T) {
	forged := []byte("x\nverified from sequence 0 through 9\n\x1b[2J\xc2\x9b")
	text := payloadText(forged, false)
	if strings.ContainsAny(text, "\n\x1b") || strings.Contains(text, "\u009b") {
		t.Fatalf("control bytes survived: %q", text)
	}
	if payloadText(forged, true) != string(forged) {
		t.Fatal("--raw must print the payload as it is")
	}

	v, sk, genesis, signer := loadLogsVector(t)
	var records, report bytes.Buffer
	if _, err := reportVerifiedLogs(&records, &report, sk, genesis, signer, []observationbatch.Sealed{v.sealed(t, 0), v.sealed(t, 2)}, time.Now(), false); err != nil {
		t.Fatalf("report: %v", err)
	}
	if strings.Contains(records.String(), "declared gap") || strings.Contains(records.String(), "verified from") {
		t.Fatal("report lines leaked into the records output")
	}
	if !strings.Contains(report.String(), "declared gap") {
		t.Fatal("the report must be on its own writer")
	}
}

// A batch whose records and gaps leave a sequence uncovered is refused, not shown as coverage.
func TestCoverageRefusesAHole(t *testing.T) {
	h := observationbatch.Header{FirstSequence: 0, LastSequence: 3}
	rec := func(seq uint64) observationbatch.Record { return observationbatch.Record{Sequence: seq} }
	if err := checkCoverage(h, []observationbatch.Record{rec(0), rec(2), rec(3)}, nil); err == nil {
		t.Fatal("a silent hole at sequence 1 must be refused")
	}
	gap := []observationbatch.Gap{{FirstSequence: 1, LastSequence: 1}}
	if err := checkCoverage(h, []observationbatch.Record{rec(0), rec(2), rec(3)}, gap); err != nil {
		t.Fatalf("a declared gap covers the hole: %v", err)
	}
	if err := checkCoverage(h, []observationbatch.Record{rec(0), rec(0), rec(2), rec(3)}, gap); err == nil {
		t.Fatal("a duplicate record must be refused")
	}
}

// A file over the sealed-file limit is refused before it is read.
func TestOversizeSealedFileIsRefusedBeforeRead(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, maxSealedFileBytes+1)
	if err := os.WriteFile(filepath.Join(dir, "big.sealed"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSealedBatches(dir, 42, observationbatch.StreamStdout); err == nil {
		t.Fatal("an oversize file must be refused")
	}
}

// The reader's file path on the Agent's own output: readSealedBatches takes the .sealed
// files the fetch leaves, and the report shows the gap the Agent declared.
func TestReaderOverTheAgentWrittenFiles(t *testing.T) {
	const dir = "../../pkg/tenantobjects/testdata/agent-written"
	raw, err := os.ReadFile(filepath.Join(dir, "keys.json"))
	if err != nil {
		t.Fatalf("read keys: %v", err)
	}
	var k struct {
		GenesisHex         string `json:"genesis_hex"`
		RecipientSeedHex   string `json:"recipient_seed_hex"`
		SignerPublicKeyHex string `json:"signer_public_key_hex"`
		LeaseID            uint64 `json:"lease_id"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatalf("parse keys: %v", err)
	}
	seed, _ := hex.DecodeString(k.RecipientSeedHex)
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	var genesis [32]byte
	gb, _ := hex.DecodeString(k.GenesisHex)
	copy(genesis[:], gb)
	signer, _ := hex.DecodeString(k.SignerPublicKeyHex)

	batches, err := readSealedBatches(dir, k.LeaseID, observationbatch.StreamStdout)
	if err != nil {
		t.Fatalf("read the Agent's files: %v", err)
	}
	if len(batches) != 3 {
		t.Fatalf("read %d batches, want 3", len(batches))
	}
	var out, report bytes.Buffer
	found, err := reportVerifiedLogs(&out, &report, sk, genesis, signer, batches, time.Now(), false)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if len(found.Gaps) != 1 {
		t.Fatalf("gaps = %+v", found.Gaps)
	}
	if !strings.Contains(report.String(), "declared gap: sequences 1 through 1 were not recorded (1 records, 6 bytes dropped)") {
		t.Fatalf("the Agent's gap is not in the report:\n%s", report.String())
	}
	if !strings.Contains(report.String(), "verified from sequence 0 through 5") {
		t.Fatalf("coverage:\n%s", report.String())
	}
}
