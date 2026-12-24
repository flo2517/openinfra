package tenantsnapshot

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

// The vectors below are the Rust encoder's output for the same inputs (pass_summary.rs), pinned on
// both sides. A change to either encoder must change both, and these vectors.
const (
	summaryOneChunkHex = "4f49534e4150534d01002222222222222222222222222222222222222222222222222222222222222222414141414141414141414141414141414141414141414141414141414141414104000000000000000100000000000000616161616161616161616161616161616161616161616161616161616161616101001000008813000000000000717171717171717171717171717171717171717171717171717171717171717133333333333333333333333333333333333333333333333333333333333333330100010000000000000081818181818181818181818181818181818181818181818181818181818181812020000000000000"
	summaryTwoChunkHex = "4f49534e4150534d010022222222222222222222222222222222222222222222222222222222222222224141414141414141414141414141414141414141414141414141414141414141040000000000000001000000000000006161616161616161616161616161616161616161616161616161616161616161010010000000101000000000007171717171717171717171717171717171717171717171717171717171717171333333333333333333333333333333333333333333333333333333333333333301000200000000000000828282828282828282828282828282828282828282828282828282828282828200101000000000000100000083838383838383838383838383838383838383838383838383838383838383831010000000000000"
)

func summaryOneChunk() SummaryV1 {
	return SummaryV1{
		SnapshotID:    summaryFill(0x22),
		ChainGenesis:  summaryFill(0x41),
		LeaseID:       4,
		OrderSequence: 1,
		VolumeID:      summaryFill(0x61),
		StreamLen:     5000,
		ContentRoot:   summaryFill(0x71),
		PassSalt:      summaryFill(0x33),
		Consistency:   ConsistencyCrash,
		Chunks: []ChunkInfo{{
			Index:            0,
			CiphertextDigest: summaryFill(0x81),
			CiphertextLen:    2 * 4112,
		}},
	}
}

func summaryTwoChunks() SummaryV1 {
	s := summaryOneChunk()
	s.StreamLen = 257 * 4096
	s.Chunks = []ChunkInfo{
		{Index: 0, CiphertextDigest: summaryFill(0x82), CiphertextLen: 256 * 4112},
		{Index: 1, CiphertextDigest: summaryFill(0x83), CiphertextLen: 4112},
	}
	return s
}

func summaryFill(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSummaryVectorsMatchTheRustEncoder(t *testing.T) {
	one, err := summaryOneChunk().Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(one); got != summaryOneChunkHex {
		t.Fatalf("one-chunk bytes differ:\n got %s\nwant %s", got, summaryOneChunkHex)
	}
	two, err := summaryTwoChunks().Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(two); got != summaryTwoChunkHex {
		t.Fatalf("two-chunk bytes differ:\n got %s\nwant %s", got, summaryTwoChunkHex)
	}
	back, err := DecodeSummaryV1(mustHex(t, summaryOneChunkHex))
	if err != nil {
		t.Fatal(err)
	}
	if back.LeaseID != 4 || back.StreamLen != 5000 || len(back.Chunks) != 1 || back.Chunks[0].CiphertextLen != 2*4112 {
		t.Fatalf("decoded summary differs: %+v", back)
	}
}

func TestSummaryRoundTripsWithTwoChunks(t *testing.T) {
	enc, err := summaryTwoChunks().Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeSummaryV1(enc)
	if err != nil {
		t.Fatal(err)
	}
	again, err := dec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, again) {
		t.Fatal("decode then encode changed the bytes")
	}
}

func TestSummaryIsNeverReadAsAManifest(t *testing.T) {
	enc := mustHex(t, summaryOneChunkHex)
	if _, err := DecodeManifestV1(enc); err == nil {
		t.Fatal("a pass summary was read as a manifest")
	}
}

func TestSummaryDecodeRefusesWhatTheLayoutDoesNotAllow(t *testing.T) {
	good := mustHex(t, summaryOneChunkHex)
	cases := map[string]func([]byte) []byte{
		"magic":         func(b []byte) []byte { b[0] = 'X'; return b },
		"format":        func(b []byte) []byte { b[8] = 2; return b },
		"serialization": func(b []byte) []byte { b[8+2+32+32+8+8+32] = 2; return b },
		"block size":    func(b []byte) []byte { b[8+2+32+32+8+8+32+1] = 1; return b },
		"consistency":   func(b []byte) []byte { b[8+2+32+32+8+8+32+1+4+8+32+32] = 9; return b },
		"reserved":      func(b []byte) []byte { b[8+2+32+32+8+8+32+1+4+8+32+32+1] = 1; return b },
		"trailing":      func(b []byte) []byte { return append(b, 0) },
		"truncated":     func(b []byte) []byte { return b[:len(b)-1] },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b := mutate(append([]byte(nil), good...))
			if _, err := DecodeSummaryV1(b); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestSummaryEncodeRefusesACutThatDecodeWouldRefuse(t *testing.T) {
	wrongCount := summaryOneChunk()
	wrongCount.Chunks = append(wrongCount.Chunks, ChunkInfo{Index: 1})
	if _, err := wrongCount.Encode(); !errors.Is(err, ErrSummaryEncoding) {
		t.Fatalf("wrong chunk count: %v", err)
	}
	badIndex := summaryTwoChunks()
	badIndex.Chunks[1].Index = 5
	if _, err := badIndex.Encode(); !errors.Is(err, ErrSummaryEncoding) {
		t.Fatalf("index not its position: %v", err)
	}
	badConsistency := summaryOneChunk()
	badConsistency.Consistency = 9
	if _, err := badConsistency.Encode(); !errors.Is(err, ErrSummaryEncoding) {
		t.Fatalf("unknown consistency: %v", err)
	}
	zeroLength := summaryOneChunk()
	zeroLength.StreamLen = 0
	if _, err := zeroLength.Encode(); !errors.Is(err, ErrStreamLen) {
		t.Fatalf("zero stream: %v", err)
	}
}

// A chunk whose length is not the sealed size of its cut is refused by both directions.
func TestSummaryRefusesAChunkLengthThatIsNotItsCut(t *testing.T) {
	bad := summaryOneChunk()
	bad.Chunks[0].CiphertextLen++
	if _, err := bad.Encode(); !errors.Is(err, ErrSummaryEncoding) {
		t.Fatalf("encode accepted a wrong chunk length: %v", err)
	}
	wire := mustHex(t, summaryOneChunkHex)
	binary.LittleEndian.PutUint64(wire[len(wire)-8:], 2*4112+1)
	if _, err := DecodeSummaryV1(wire); !errors.Is(err, ErrSummaryEncoding) {
		t.Fatalf("decode accepted a wrong chunk length: %v", err)
	}
}
