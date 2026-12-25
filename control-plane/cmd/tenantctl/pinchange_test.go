package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/providerkey"
)

// The message says what changed. Only a rotation suggests the accept flag.
func TestPinChangedMessageSaysWhatChanged(t *testing.T) {
	present := bytes.Repeat([]byte{0x11}, 32)
	var inForce providerkey.ChainKey
	copy(inForce.Present[:], present)
	pinnedOther := append(bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 1984)...)
	pinnedSame := append(append([]byte(nil), present...), bytes.Repeat([]byte{0x33}, 1952)...)

	inForce.Rotations = 2
	rotated := pinChangedError(pinnedOther, inForce)
	if !strings.Contains(rotated.Error(), "counter 2") || !strings.Contains(rotated.Error(), "accept-changed-key") {
		t.Fatalf("a rotation must say so with its counter and name the flag, got %q", rotated)
	}

	inForce.Rotations = 0
	noRotation := pinChangedError(pinnedOther, inForce)
	if strings.Contains(noRotation.Error(), "accept-changed-key") || strings.Contains(noRotation.Error(), "rotated") {
		t.Fatalf("a different Ed25519 key with no rotation must not say rotated nor suggest the flag, got %q", noRotation)
	}

	inForce.Rotations = 2
	pqOnly := pinChangedError(pinnedSame, inForce)
	if strings.Contains(pqOnly.Error(), "accept-changed-key") || strings.Contains(pqOnly.Error(), "rotated its key") {
		t.Fatalf("a post-quantum change under the same Ed25519 key must not say rotated nor suggest the flag, got %q", pqOnly)
	}
	if !errors.Is(pqOnly, providerkey.ErrPinChanged) || !errors.Is(rotated, providerkey.ErrPinChanged) {
		t.Fatal("the message must keep the pin error for errors.Is")
	}
}

// A statement from before a rotation is named as such, so the tenant is not told the signature is bad.
func TestStaleStatementIsNamedAsBeforeARotation(t *testing.T) {
	for _, cause := range []error{providerkey.ErrCounter, providerkey.ErrNotChainKey} {
		got := staleStatementError(cause)
		if !strings.Contains(got.Error(), "before a rotation") {
			t.Fatalf("a statement refused for %v must say the logs predate a rotation, got %q", cause, got)
		}
		if !errors.Is(got, cause) {
			t.Fatalf("the message must keep %v for errors.Is", cause)
		}
	}
	other := errors.New("bad signature")
	if staleStatementError(other) != other {
		t.Fatal("a refusal that is not about the counter or the key passes unchanged")
	}
}
