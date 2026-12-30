package observationbatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/hybridkem"
	observationv1 "github.com/openinfra/network/protocol/generated/go/observation/v1"
)

// vector mirrors testdata/observation_batch_proto_v2.json, written by the Rust test
// write_go_vector in provider-agent/crates/agent-chain/src/observation_seal.rs.
type vector struct {
	Format             string        `json:"format"`
	GenesisHex         string        `json:"genesis_hex"`
	RecipientSeedHex   string        `json:"recipient_seed_hex"`
	SignerPublicKeyHex string        `json:"signer_public_key_hex"`
	Batches            []vectorBatch `json:"batches"`
}

type vectorBatch struct {
	LeaseID       uint64 `json:"lease_id"`
	Stream        string `json:"stream"`
	FirstSequence uint64 `json:"first_sequence"`
	LastSequence  uint64 `json:"last_sequence"`
	SegmentIDHex  string `json:"segment_id_hex"`
	// The predecessor fields are null on a segment's batches that name none.
	PredecessorSegmentHex *string `json:"predecessor_segment_hex"`
	PredecessorHeadHex    *string `json:"predecessor_head_hex"`
	PreviousDigestHex     string  `json:"previous_digest_hex"`
	EnvelopeHex           string  `json:"envelope_hex"`
	DigestHex             string  `json:"digest_hex"`
	SignatureHex          string  `json:"signature_hex"`
	Records               []struct {
		Sequence     uint64 `json:"sequence"`
		ReceivedAtMs uint64 `json:"received_at_ms"`
		PayloadHex   string `json:"payload_hex"`
	} `json:"records"`
	Gaps []struct {
		FirstSequence  uint64 `json:"first_sequence"`
		LastSequence   uint64 `json:"last_sequence"`
		DroppedRecords uint64 `json:"dropped_records"`
		DroppedBytes   uint64 `json:"dropped_bytes"`
	} `json:"gaps"`
}

const vectorPath = "testdata/observation_batch_proto_v2.json"

func loadVector(t *testing.T) (vector, *hybridkem.PrivateKey, [32]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if v.Format != "openinfra-observation-go-vector-v2" {
		t.Fatalf("unexpected vector format %q", v.Format)
	}
	seed := mustHex(t, v.RecipientSeedHex)
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	var genesis [32]byte
	copy(genesis[:], mustHex(t, v.GenesisHex))
	return v, sk, genesis, mustHex(t, v.SignerPublicKeyHex)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func streamOf(t *testing.T, name string) Stream {
	t.Helper()
	switch name {
	case "stdout":
		return StreamStdout
	case "stderr":
		return StreamStderr
	case "metrics":
		return StreamMetrics
	}
	t.Fatalf("unknown stream %q", name)
	return 0
}

// segment builds a batch's segment from the vector fields (see control-plane's vector
// generator): a predecessor is set only when both of its fields are.
func (b vectorBatch) segment(t *testing.T) Segment {
	t.Helper()
	return segmentFields(t, b.SegmentIDHex, b.PredecessorSegmentHex, b.PredecessorHeadHex)
}

func segmentFields(t *testing.T, id string, predSegment, predHead *string) Segment {
	t.Helper()
	var seg Segment
	copy(seg.ID[:], mustHex(t, id))
	if predSegment != nil && predHead != nil {
		p := Predecessor{}
		copy(p.Segment[:], mustHex(t, *predSegment))
		copy(p.Head[:], mustHex(t, *predHead))
		seg.Predecessor = &p
	}
	return seg
}

func sealedOf(t *testing.T, b vectorBatch) Sealed {
	t.Helper()
	var digest [32]byte
	copy(digest[:], mustHex(t, b.DigestHex))
	return Sealed{
		Header: Header{
			LeaseID:       b.LeaseID,
			Stream:        streamOf(t, b.Stream),
			FirstSequence: b.FirstSequence,
			LastSequence:  b.LastSequence,
			Segment:       b.segment(t),
		},
		Envelope:  mustHex(t, b.EnvelopeHex),
		Digest:    digest,
		Signature: mustHex(t, b.SignatureHex),
	}
}

// Every batch in the Rust-generated vector opens, verifies and decodes to the
// records and gaps Rust wrote.
func TestOpensTheRustVector(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	for i, b := range v.Batches {
		opened, err := Open(sk, genesis, signer, sealedOf(t, b))
		if err != nil {
			t.Fatalf("batch %d: open: %v", i, err)
		}
		if len(opened.Records) != len(b.Records) {
			t.Fatalf("batch %d: %d records, want %d", i, len(opened.Records), len(b.Records))
		}
		for j, want := range b.Records {
			got := opened.Records[j]
			if got.Sequence != want.Sequence || got.ReceivedAtMs != want.ReceivedAtMs {
				t.Errorf("batch %d record %d: header fields differ", i, j)
			}
			if !bytes.Equal(got.Payload, mustHex(t, want.PayloadHex)) {
				t.Errorf("batch %d record %d: payload differs", i, j)
			}
		}
		if len(opened.Gaps) != len(b.Gaps) {
			t.Fatalf("batch %d: %d gaps, want %d", i, len(opened.Gaps), len(b.Gaps))
		}
		for j, want := range b.Gaps {
			got := opened.Gaps[j]
			if got.FirstSequence != want.FirstSequence || got.LastSequence != want.LastSequence ||
				got.DroppedRecords != want.DroppedRecords || got.DroppedBytes != want.DroppedBytes {
				t.Errorf("batch %d gap %d: fields differ", i, j)
			}
		}
	}
}

func TestMetricsStreamIsPreserved(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	var metrics vectorBatch
	for _, b := range v.Batches {
		if b.Stream == "metrics" {
			metrics = b
		}
	}
	opened, err := Open(sk, genesis, signer, sealedOf(t, metrics))
	if err != nil {
		t.Fatalf("open metrics batch: %v", err)
	}
	if opened.Header.Stream != StreamMetrics {
		t.Fatalf("stream = %d, want metrics", opened.Header.Stream)
	}
}

// A tampered envelope is caught by the digest before the HPKE open.
func TestTamperedEnvelopeIsRefusedByDigest(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	sealed := sealedOf(t, v.Batches[0])
	sealed.Envelope[len(sealed.Envelope)-1] ^= 1
	_, err := Open(sk, genesis, signer, sealed)
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("err = %v, want ErrDigestMismatch", err)
	}
}

// A tampered digest is caught by the signature check, which runs first.
func TestTamperedDigestFailsTheSignature(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	sealed := sealedOf(t, v.Batches[0])
	sealed.Digest[0] ^= 1
	_, err := Open(sk, genesis, signer, sealed)
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

// A header moved to another lease fails the signature, so it cannot be replayed.
func TestMovedHeaderFailsTheSignature(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	sealed := sealedOf(t, v.Batches[0])
	sealed.Header.LeaseID++
	_, err := Open(sk, genesis, signer, sealed)
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

// A batch from another chain (different genesis) does not open.
func TestWrongGenesisFailsTheOpen(t *testing.T) {
	v, sk, _, signer := loadVector(t)
	var other [32]byte
	other[0] = 0xff
	_, err := Open(sk, other, signer, sealedOf(t, v.Batches[0]))
	if err == nil {
		t.Fatal("open succeeded under the wrong genesis")
	}
}

// A signature from another identity is refused.
func TestWrongSignerIsRefused(t *testing.T) {
	v, sk, genesis, _ := loadVector(t)
	other := mustHex(t, v.SignerPublicKeyHex)
	other[len(other)-1] ^= 1 // keep the length, change the key
	_, err := Open(sk, genesis, other, sealedOf(t, v.Batches[0]))
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

// buildPlaintext encodes a message with the given fields and returns its bytes.
func buildPlaintext(t *testing.T, version uint32, stream, gapStream observationv1.Stream) []byte {
	t.Helper()
	msg := &observationv1.ObservationBatch{
		Version:        version,
		LeaseId:        42,
		Stream:         stream,
		FirstSequence:  0,
		LastSequence:   2,
		PreviousDigest: make([]byte, 32),
		Records:        []*observationv1.Record{{Sequence: 0, ReceivedAtMs: 1, Payload: []byte("hello")}},
		Gaps: []*observationv1.Gap{{
			Stream: gapStream, FirstSequence: 1, LastSequence: 1, DroppedRecords: 1, DroppedBytes: 4,
		}},
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// A well-formed plaintext decodes to the header, records and gaps it carries.
func TestDecodeAcceptsAWellFormedMessage(t *testing.T) {
	b := buildPlaintext(t, ProtoVersion, observationv1.Stream_STREAM_STDOUT, observationv1.Stream_STREAM_STDOUT)
	opened, err := decode(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if opened.Header.Stream != StreamStdout || len(opened.Records) != 1 || len(opened.Gaps) != 1 {
		t.Fatalf("unexpected decode result: %+v", opened)
	}
}

// Garbage is refused as malformed, never a panic.
func TestDecodeRefusesGarbage(t *testing.T) {
	if _, err := decode([]byte{0xff, 0xff, 0xff}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// The shared negative vectors (sdk/vectors/observation-batch-negative.json) are read by
// both the Go and the Rust tests: the base batch decodes, and each refused case is malformed.
func TestDecodeSharedNegativeVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../sdk/vectors/observation-batch-negative.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v struct {
		Base    string `json:"base"`
		Refused []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	base, err := hex.DecodeString(v.Base)
	if err != nil {
		t.Fatalf("base hex: %v", err)
	}
	if _, err := decode(base); err != nil {
		t.Fatalf("base batch must decode: %v", err)
	}
	if len(v.Refused) == 0 {
		t.Fatal("no refused cases in the shared vectors")
	}
	for _, c := range v.Refused {
		b, err := hex.DecodeString(c.Hex)
		if err != nil {
			t.Fatalf("%s: hex: %v", c.Name, err)
		}
		if _, err := decode(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: err = %v, want ErrMalformed", c.Name, err)
		}
	}
}

// A trailing zero byte is an invalid protobuf tag and is refused.
func TestDecodeRefusesTrailingZeroByte(t *testing.T) {
	b := append(buildPlaintext(t, ProtoVersion, observationv1.Stream_STREAM_STDOUT, observationv1.Stream_STREAM_STDOUT), 0)
	if _, err := decode(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// Plaintext over the 1 MiB limit is refused before decoding.
func TestDecodeRefusesOversizePlaintext(t *testing.T) {
	if _, err := decode(make([]byte, MaxPlaintextBytes+1)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// Only version 1 is accepted.
func TestDecodeRefusesUnsupportedVersion(t *testing.T) {
	b := buildPlaintext(t, 2, observationv1.Stream_STREAM_STDOUT, observationv1.Stream_STREAM_STDOUT)
	if _, err := decode(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// The unspecified stream is refused on the batch and on a gap.
func TestDecodeRefusesUnspecifiedStream(t *testing.T) {
	if _, err := decode(buildPlaintext(t, ProtoVersion, observationv1.Stream_STREAM_UNSPECIFIED, observationv1.Stream_STREAM_STDOUT)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("batch stream: err = %v, want ErrMalformed", err)
	}
	if _, err := decode(buildPlaintext(t, ProtoVersion, observationv1.Stream_STREAM_STDOUT, observationv1.Stream_STREAM_UNSPECIFIED)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("gap stream: err = %v, want ErrMalformed", err)
	}
}

// A gap on another stream than the batch is refused.
func TestDecodeRefusesGapOnAnotherStream(t *testing.T) {
	b := buildPlaintext(t, ProtoVersion, observationv1.Stream_STREAM_STDOUT, observationv1.Stream_STREAM_STDERR)
	if _, err := decode(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// Too many records are refused after decoding.
func TestDecodeRefusesTooManyRecords(t *testing.T) {
	msg := &observationv1.ObservationBatch{Version: ProtoVersion, Stream: observationv1.Stream_STREAM_STDOUT}
	for i := 0; i <= MaxRecords; i++ {
		msg.Records = append(msg.Records, &observationv1.Record{Sequence: uint64(i)})
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := decode(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// The vector's batches are: stdout (first), metrics (first), stdout (continuation).
// Each stream's chain opens its own batches in order.
func TestChainAcceptsTheRustVectorPerStream(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	stdout, metrics := &Chain{}, &Chain{}
	for i, b := range v.Batches {
		chain := stdout
		if b.Stream == "metrics" {
			chain = metrics
		}
		if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, b)); err != nil {
			t.Fatalf("batch %d: %v", i, err)
		}
	}
	last, _, ok := stdout.Verified()
	if !ok || last != 3 {
		t.Fatalf("stdout verified through %d (ok=%v), want 3", last, ok)
	}
}

// A batch that starts mid-stream is a starting point: the reader accepts it and
// reports that nothing before it is known, rather than claiming a complete log.
func TestChainAcceptsAMidStreamStartingPoint(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	var chain Chain
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[2])); err != nil {
		t.Fatalf("starting point: %v", err)
	}
	from, fromStart, ok := chain.Coverage()
	if !ok || from != 3 || fromStart {
		t.Fatalf("coverage = (%d, fromStart=%v, ok=%v), want verified from 3 with nothing known before", from, fromStart, ok)
	}
}

// The rule itself, checked directly: the zero link is only for a stream's start.
func TestLinkAllowedRule(t *testing.T) {
	zero := [32]byte{}
	var link [32]byte
	link[0] = 7
	var last [32]byte
	last[0] = 9
	cases := []struct {
		name     string
		started  bool
		first    uint64
		linkWant [32]byte
		link     [32]byte
		ok       bool
	}{
		{"start at 0 with zero link", false, 0, zero, zero, true},
		{"start at 0 with a link", false, 0, zero, link, false},
		{"mid-stream starting point with a link", false, 3, zero, link, true},
		{"mid-stream starting point with zero link", false, 3, zero, zero, false},
		{"continuation with predecessor link", true, 4, last, last, true},
		{"continuation with wrong link", true, 4, last, link, false},
		{"continuation with zero link", true, 4, last, zero, false},
	}
	for _, c := range cases {
		if got := linkAllowed(c.started, c.linkWant, c.first, c.link); got != c.ok {
			t.Errorf("%s: allowed = %v, want %v", c.name, got, c.ok)
		}
	}
}

// Replaying an earlier batch is refused, and the verified position does not move.
func TestChainRefusesAReplayAndStaysPut(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	var chain Chain
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[0])); err != nil {
		t.Fatalf("first batch: %v", err)
	}
	before, _, _ := chain.Verified()
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[0])); !errors.Is(err, ErrChainBreak) {
		t.Fatalf("replay err = %v, want ErrChainBreak", err)
	}
	if after, _, _ := chain.Verified(); after != before {
		t.Fatalf("verified moved from %d to %d on a refused replay", before, after)
	}
}

// A batch from another stream than the chain is refused before it is opened.
func TestChainRefusesAnotherStream(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	var chain Chain
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[0])); err != nil {
		t.Fatalf("stdout batch: %v", err)
	}
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[1])); !errors.Is(err, ErrChainBreak) {
		t.Fatalf("metrics batch err = %v, want ErrChainBreak", err)
	}
}

// Link must equal the value the Rust side computes: the continuation in the vector
// carries the link of the first stdout batch, computed here from its bytes.
func TestLinkMatchesTheRustContinuation(t *testing.T) {
	v, _, _, _ := loadVector(t)
	first := sealedOf(t, v.Batches[0])
	want := Link(first)
	got := mustHex(t, v.Batches[2].PreviousDigestHex)
	if !bytes.Equal(want[:], got) {
		t.Fatalf("Link = %x, the vector's continuation carries %x", want, got)
	}
}

// previous_digest must be exactly 32 bytes on the wire.
func TestDecodeRefusesAShortPreviousDigest(t *testing.T) {
	msg := &observationv1.ObservationBatch{
		Version: 1, LeaseId: 42, Stream: observationv1.Stream_STREAM_STDOUT,
		FirstSequence: 0, LastSequence: 0, PreviousDigest: make([]byte, 31),
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := decode(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// The sequence rule, checked directly: a later batch must start right after the last one.
func TestSequenceFollowsRule(t *testing.T) {
	if !sequenceFollows(false, 0, 7) {
		t.Fatal("a stream's first batch may start anywhere (mid-stream starting point)")
	}
	if !sequenceFollows(true, 2, 3) {
		t.Fatal("the batch after sequence 2 starts at 3")
	}
	if sequenceFollows(true, 2, 4) || sequenceFollows(true, 2, 2) {
		t.Fatal("a jump or a repeat after sequence 2 must be refused")
	}
}

// A batch that does not follow the verified sequence is refused by the chain, even when
// its link matches: a cut or a re-sealed range never gets in as verified coverage.
func TestChainRefusesABatchThatDoesNotFollow(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	var chain Chain
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[0])); err != nil {
		t.Fatalf("first batch: %v", err)
	}
	// The chain has verified through sequence 2. Batch 2 starts at 3, so it follows.
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[2])); err != nil {
		t.Fatalf("the following batch: %v", err)
	}
	// Batch 2 again starts at 3, but the chain is now at 3: it must be refused, and it
	// must leave the chain where it was.
	before, _, _ := chain.Verified()
	if _, err := chain.Accept(sk, genesis, signer, sealedOf(t, v.Batches[2])); err != ErrChainBreak {
		t.Fatalf("a batch that does not follow must be refused, got %v", err)
	}
	if after, _, _ := chain.Verified(); after != before {
		t.Fatal("a refused batch moved the verified point")
	}
}

// The unknown-count marker is the Agent's UNKNOWN_DROPPED (SG52): u64::MAX, and the largest count
// is one below it. The Rust side checks the same two values in agent-core.
func TestUnknownDroppedIsTheSharedMarker(t *testing.T) {
	if UnknownDropped != math.MaxUint64 {
		t.Fatalf("UnknownDropped = %d, want u64::MAX", UnknownDropped)
	}
	if MaxKnownDropped != UnknownDropped-1 {
		t.Fatalf("MaxKnownDropped = %d, want one below the marker", MaxKnownDropped)
	}
	if !(Gap{DroppedRecords: UnknownDropped}).Unknown() || (Gap{DroppedRecords: MaxKnownDropped}).Unknown() {
		t.Fatal("Unknown must hold for the marker only")
	}
}
