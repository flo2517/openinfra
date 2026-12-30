package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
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

// The command writes the public half next to the keystore, and that file is what the grant commands take.
func TestKeystoreObservationWritesThePublicKeyFileTheGrantTakes(t *testing.T) {
	pass := "correct horse battery staple"
	saved := stdinReader
	t.Cleanup(func() { stdinReader = saved })
	stdinReader = bufio.NewReader(strings.NewReader(pass + "\n" + pass + "\n"))
	out := filepath.Join(t.TempDir(), "observation.key")
	if err := runKeystoreObservation([]string{"--out", out}); err != nil {
		t.Fatal(err)
	}
	public, err := loadObservationPublicKey(out + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	private, err := observationKeyFromKeystore(blob, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(public.Bytes(), private.PublicKey().Bytes()) {
		t.Fatal("the .pub file is not the public half of the keystore")
	}
	if _, err := loadObservationPublicKey(out); err == nil || !strings.Contains(err.Error(), ".pub") {
		t.Fatalf("the keystore given in place of its .pub file: got %v", err)
	}

	// A .pub file already there is never overwritten, and no keystore is left behind.
	other := filepath.Join(t.TempDir(), "observation.key")
	if err := os.WriteFile(other+".pub", []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runKeystoreObservation([]string{"--out", other}); err == nil {
		t.Fatal("an existing .pub file was accepted")
	}
	if _, err := os.Stat(other); err == nil {
		t.Fatal("a keystore was written although its .pub file was refused")
	}
}

func TestAMissingObservationKeySaysHowToMakeIt(t *testing.T) {
	err := runLogsGrant([]string{"--wallet", "w", "--key", "k", "--chain", "c", "--mailboxes", "m", "--lease", "1"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--observation-key") || !strings.Contains(err.Error(), "tenantctl keystore observation --out") {
		t.Fatalf("logs-grant without the key: %v", err)
	}
}
