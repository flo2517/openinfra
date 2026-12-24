package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/eventlog"
)

// CP-14: the witness checks an entry only against signers it was given.
func TestWitnessRefusesAnEntryFromAnUntrustedSigner(t *testing.T) {
	trustedKey := [32]byte{1}
	other := [32]byte{2}
	entries := []eventlog.Entry{{Sequence: 1, SignerPublicKey: trustedKey}, {Sequence: 2, SignerPublicKey: other}}
	err := checkTrustedSigners(entries, map[[32]byte]bool{trustedKey: true})
	if err == nil || !strings.Contains(err.Error(), "sequence 2") {
		t.Fatalf("a log signed by an untrusted key must be rejected at the entry, got %v", err)
	}
	if err := checkTrustedSigners(entries[:1], map[[32]byte]bool{trustedKey: true}); err != nil {
		t.Fatalf("a log signed by trusted keys passes this check: %v", err)
	}
}

func TestWitnessRequiresItsSignerList(t *testing.T) {
	t.Setenv("EVENTWITNESS_TRUSTED_SIGNERS", "")
	if _, err := trustedSignersFromEnv(); err == nil {
		t.Fatal("no signer list: the witness must not run")
	}
	t.Setenv("EVENTWITNESS_TRUSTED_SIGNERS", "abcd")
	if _, err := trustedSignersFromEnv(); err == nil {
		t.Fatal("a short key is refused")
	}
	t.Setenv("EVENTWITNESS_TRUSTED_SIGNERS", strings.Repeat("01", 32))
	trusted, err := trustedSignersFromEnv()
	if err != nil || len(trusted) != 1 {
		t.Fatalf("one 32-byte key: %v %d", err, len(trusted))
	}
}
