package queuepayload

import (
	"bytes"
	"testing"

	"github.com/openinfra/network/internal/hybridkem"
)

func consumerKeys(t *testing.T) (*hybridkem.PublicKey, *hybridkem.PrivateKey) {
	t.Helper()
	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pk, sk
}

func TestRoundTripOpensAndChecksThePayloadHash(t *testing.T) {
	pk, sk := consumerKeys(t)
	producer := [32]byte{1}
	ct, ph, err := Seal(pk, []byte("orders"), producer, 1, []byte("order #42"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(sk, []byte("orders"), producer, 1, ph, ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "order #42" {
		t.Fatalf("plaintext = %q", got)
	}
}

// A low-entropy message hashed without a salt could be guessed from the entry.
// With the salt, a guess does not reproduce payload_hash, and two seals of the
// same text give different hashes.
func TestLowEntropyPayloadIsNotGuessableFromTheHash(t *testing.T) {
	pk, _ := consumerKeys(t)
	producer := [32]byte{2}
	_, h1, err := Seal(pk, []byte("q"), producer, 1, []byte("yes"))
	if err != nil {
		t.Fatal(err)
	}
	_, h2, err := Seal(pk, []byte("q"), producer, 1, []byte("yes"))
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 {
		t.Fatal("the same plaintext must not give the same payload_hash")
	}
	// An attacker guessing "yes" without the salt computes a hash that matches neither.
	guess := Hash(nil, []byte("yes"))
	if guess == h1 || guess == h2 {
		t.Fatal("an unsalted guess matched a payload_hash")
	}
}

// The HPKE info binds the message: a body sealed for one sequence does not
// open as another, or under another queue.
func TestSealedBodyIsBoundToQueueAndSequence(t *testing.T) {
	pk, sk := consumerKeys(t)
	producer := [32]byte{3}
	ct, ph, err := Seal(pk, []byte("orders"), producer, 1, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sk, []byte("orders"), producer, 2, ph, ct); err == nil {
		t.Fatal("a body must not open at another sequence")
	}
	if _, err := Open(sk, []byte("other"), producer, 1, ph, ct); err == nil {
		t.Fatal("a body must not open under another queue")
	}
}

func TestPayloadHashMismatchRefused(t *testing.T) {
	pk, sk := consumerKeys(t)
	producer := [32]byte{4}
	ct, ph, err := Seal(pk, []byte("q"), producer, 1, []byte("real"))
	if err != nil {
		t.Fatal(err)
	}
	ph[0] ^= 1
	if _, err := Open(sk, []byte("q"), producer, 1, ph, ct); err == nil {
		t.Fatal("a wrong payload_hash must be refused")
	}
}

func TestEmptyAndOversizedRefused(t *testing.T) {
	pk, _ := consumerKeys(t)
	if _, _, err := Seal(pk, []byte("q"), [32]byte{}, 1, nil); err == nil {
		t.Fatal("empty payload must be refused")
	}
	big := bytes.Repeat([]byte{1}, MaxPlaintextBytes+1)
	if _, _, err := Seal(pk, []byte("q"), [32]byte{}, 1, big); err == nil {
		t.Fatal("oversized payload must be refused")
	}
}
