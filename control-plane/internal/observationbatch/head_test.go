package observationbatch

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The head the Rust writer made (write_go_head_vector): it must verify here, under the head
// domain, with the Agent's key.
func TestRustHeadVerifiesHere(t *testing.T) {
	blob, err := os.ReadFile("testdata/head_rust_v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	keyHex, err := os.ReadFile("testdata/head_rust_v2.pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(keyHex)))
	if err != nil {
		t.Fatal(err)
	}
	head, err := DecodeHead(blob)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if head.Genesis != filled(0xaa) || head.BlockHash != filled(0xbb) {
		t.Fatalf("the genesis or the block hash differs from the Rust test values")
	}
	if head.LeaseID != 42 || head.Stream != StreamStdout || head.Height != 1234 {
		t.Fatalf("fields: %+v", head)
	}
	if head.Segment != [16]byte{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11} {
		t.Fatalf("segment: %x", head.Segment)
	}
	if head.Covered == nil || head.Covered.LastSequence != 7 || head.Covered.Link != ([32]byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}) {
		t.Fatalf("cover: %+v", head.Covered)
	}
	if err := VerifyHead(pub, head); err != nil {
		t.Fatalf("the Rust head does not verify in Go: %v", err)
	}

	// A head moved to another height is refused: the height is signed.
	moved := head
	moved.Height++
	if err := VerifyHead(pub, moved); err == nil {
		t.Fatal("a head with a changed height verified")
	}
}

// A head with nothing recorded has an absent cover: the flag must be 0 and the bytes zero.
func TestDecodeHeadRefusesNonCanonicalAbsentCover(t *testing.T) {
	blob, err := os.ReadFile("testdata/head_rust_v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	// Set the cover flag to 0 but keep the cover bytes: refused.
	bad := append([]byte(nil), blob...)
	bad[len(headMagic)+1+8+1+16] = 0
	if _, err := DecodeHead(bad); err == nil {
		t.Fatal("a cover without its flag decoded")
	}
	// Trailing bytes are refused.
	if _, err := DecodeHead(append(append([]byte(nil), blob...), 0)); err == nil {
		t.Fatal("trailing bytes decoded")
	}
	// Other versions are refused.
	v2 := append([]byte(nil), blob...)
	v2[len(headMagic)] = 2
	if _, err := DecodeHead(v2); err == nil {
		t.Fatal("version 2 decoded")
	}
}

func filled(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}
