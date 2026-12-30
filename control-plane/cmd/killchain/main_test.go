package main

import (
	"bytes"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// A provider that never rotated has no key in force on the chain: the reader connects with its account's key.
func TestUsageReaderUsesTheAccountWhenTheChainHoldsNoKeyInForce(t *testing.T) {
	var account [32]byte
	account[0] = 7
	got, err := usageKeyFor(account, []blockchainbridge.KeyInForceRead{{Account: account}})
	if err != nil {
		t.Fatalf("never rotated: %v", err)
	}
	if !bytes.Equal(got, account[:]) {
		t.Fatalf("never rotated: connects with %x, want the account %x", got, account[:])
	}
}

// After a rotation the Agent presents the key in force, so the reader connects with that key, not the account.
func TestUsageReaderUsesTheKeyInForceAfterARotation(t *testing.T) {
	var account, present [32]byte
	account[0], present[0] = 7, 9
	got, err := usageKeyFor(account, []blockchainbridge.KeyInForceRead{{Account: account, Current: present[:], Rotations: 1}})
	if err != nil {
		t.Fatalf("rotated: %v", err)
	}
	if !bytes.Equal(got, present[:]) {
		t.Fatalf("rotated: connects with %x, want the key in force %x", got, present[:])
	}
}

// A stored key of the wrong size, or a read that is not one provider, is refused rather than guessed.
func TestUsageReaderRefusesAMalformedReadOfTheChain(t *testing.T) {
	var account [32]byte
	if _, err := usageKeyFor(account, []blockchainbridge.KeyInForceRead{{Account: account, Current: []byte{1, 2, 3}}}); err == nil {
		t.Fatal("a key of 3 bytes was accepted")
	}
	if _, err := usageKeyFor(account, nil); err == nil {
		t.Fatal("no read at all was accepted")
	}
}
