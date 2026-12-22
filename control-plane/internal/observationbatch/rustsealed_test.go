package observationbatch

import (
	"bytes"
	"os"
	"testing"
)

// A sealed file written by the Rust Agent (agent-chain, observation_chain) must parse
// here and re-encode to the same bytes: the two sides share one layout.
func TestRustSealedFileRoundTripsByteForByte(t *testing.T) {
	raw, err := os.ReadFile("testdata/sealed_rust_v1.bin")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	sealed, err := UnmarshalSealed(raw)
	if err != nil {
		t.Fatalf("parse the Rust sealed file: %v", err)
	}
	if sealed.Header.LeaseID != 42 || sealed.Header.Stream != StreamStdout ||
		sealed.Header.FirstSequence != 0 || sealed.Header.LastSequence != 1 {
		t.Fatalf("header = %+v", sealed.Header)
	}
	again, err := MarshalSealed(sealed)
	if err != nil {
		t.Fatalf("re-encode: %v", err)
	}
	if !bytes.Equal(again, raw) {
		t.Fatal("re-encoding the Rust sealed file changed its bytes")
	}
}
