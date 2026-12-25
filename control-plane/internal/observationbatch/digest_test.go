package observationbatch

import (
	"os"
	"testing"
)

// A Rust-built sealed batch is checked against its own digest; a changed envelope under the same digest
// and header is refused before any signature is looked at (SG91).
func TestTheDigestMustBeTheDigestOfTheEnvelope(t *testing.T) {
	raw, err := os.ReadFile("testdata/sealed_rust_v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := UnmarshalSealed(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckDigest(sealed); err != nil {
		t.Fatalf("the Agent's own digest passes: %v", err)
	}
	changed := sealed
	changed.Envelope = append([]byte(nil), sealed.Envelope...)
	changed.Envelope[len(changed.Envelope)-1] ^= 0x01
	if err := CheckDigest(changed); err == nil {
		t.Fatal("an envelope changed under the same digest is refused")
	}
	if err := VerifySealed(make([]byte, 32), changed); err == nil {
		t.Fatal("VerifySealed refuses a changed envelope before the signature")
	}
}
