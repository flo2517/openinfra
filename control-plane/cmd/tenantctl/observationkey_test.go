package main

import (
	"bytes"
	"testing"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/tenantkeystore"
)

// The keystore opens to the same observation key the seed produces, and a wrong
// passphrase opens nothing.
func TestObservationKeystoreRoundTrip(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, tenantkeystore.SeedLen)
	pass := []byte("correct horse battery staple")
	blob, err := tenantkeystore.Seal(seed, pass)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	got, err := observationKeyFromKeystore(blob, pass)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	want, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if !bytes.Equal(got.PublicKey().Bytes(), want.PublicKey().Bytes()) {
		t.Fatal("opened key does not match the seed's key")
	}
	if _, err := observationKeyFromKeystore(blob, []byte("wrong")); err == nil {
		t.Fatal("a wrong passphrase opened the observation keystore")
	}
}
