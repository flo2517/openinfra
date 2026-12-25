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

	// A rotation is a new counter with its own pin, so a different key under the counter in force is never a
	// rotation, and the accept flag is not suggested for it.
	inForce.Rotations = 2
	rotated := pinChangedError(pinnedOther, inForce)
	if !strings.Contains(rotated.Error(), "counter 2") || strings.Contains(rotated.Error(), "accept-changed-key") || strings.Contains(rotated.Error(), "rotated") {
		t.Fatalf("a different key under the counter in force must name that counter and not claim a rotation, got %q", rotated)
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

// A statement under a counter below the one in force is named as a statement from before a rotation, so the tenant is
// not told the signature is bad (only then).
func TestStaleStatementIsNamedAsBeforeARotation(t *testing.T) {
	inForce := providerkey.ChainKey{Rotations: 2}
	for _, cause := range []error{providerkey.ErrCounter, providerkey.ErrNotChainKey} {
		got := staleStatementError(cause, 1, inForce)
		if !strings.Contains(got.Error(), "rotated its key after this statement") || !strings.Contains(got.Error(), "--old-statement") {
			t.Fatalf("a statement from counter 1 with the chain at 2 must say the provider rotated and name the flag, got %q", got)
		}
		if !errors.Is(got, cause) {
			t.Fatalf("the message must keep %v for errors.Is", cause)
		}
	}
	other := errors.New("bad signature")
	if staleStatementError(other, 1, inForce) != other {
		t.Fatal("a refusal that is not about the counter or the key passes unchanged")
	}
}

// With the chain at counter 0 no rotation ever took place, so a refused statement is not called one.
func TestStatementRefusedAtCounterZeroIsNotCalledARotation(t *testing.T) {
	got := staleStatementError(providerkey.ErrNotChainKey, 0, providerkey.ChainKey{Rotations: 0})
	if strings.Contains(got.Error(), "rotated") {
		t.Fatalf("no rotation took place at counter 0, got %q", got)
	}
	if !strings.Contains(got.Error(), "not from this provider's key") || !errors.Is(got, providerkey.ErrNotChainKey) {
		t.Fatalf("a statement that is not this provider's key must say so and keep the cause, got %q", got)
	}
}
