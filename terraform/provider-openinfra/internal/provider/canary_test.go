package provider

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Canary tests (ADR-062 §7 guards): a value that must never reach a plan, a
// state file, a log or an error message is planted, and the code paths that
// could echo it are run. The canaries are distinctive strings, so a match in
// any message is a leak. The live-chain paths are covered by e2e/run.sh.

const (
	canaryPassphrase = "CANARY-PASSPHRASE-7f3a91"
	canarySeedByte   = 0x5a
)

func canarySeed() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = canarySeedByte
	}
	return seed
}

// assertNoCanary fails when a message contains any planted value, in plain
// text or in hex (the form a seed takes in a dump).
func assertNoCanary(t *testing.T, where, message string) {
	t.Helper()
	seedHex := hex.EncodeToString(canarySeed())
	for _, secret := range []string{canaryPassphrase, seedHex, strings.ToUpper(seedHex)} {
		if strings.Contains(message, secret) {
			t.Fatalf("%s leaks a canary value: %q", where, message)
		}
	}
}

// A keystore that cannot be opened: the passphrase and the seed are planted
// in its bytes, and the wrong passphrase is in the environment.
func TestWalletErrorsDoNotEchoCanaries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tenant.keystore")
	garbage := append([]byte(canaryPassphrase+"\n"), canarySeed()...)
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(PassphraseEnv, "wrong-"+canaryPassphrase)

	_, _, err := loadSeed(path)
	if err == nil {
		t.Fatal("a corrupt keystore loaded")
	}
	assertNoCanary(t, "the keystore error", err.Error())
}

// A plaintext seed: whatever loadSeed says, the warning and any error must
// not print the seed.
func TestPlaintextWarningDoesNotEchoTheSeed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tenant.seed")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(canarySeed())), 0o600); err != nil {
		t.Fatal(err)
	}
	seed, warning, err := loadSeed(path)
	defer zeroSeed(seed)
	if err != nil {
		assertNoCanary(t, "the plaintext seed error", err.Error())
	}
	assertNoCanary(t, "the plaintext warning", warning)
}

// The salt path: a short seed must be refused, and the refusal must not
// print the seed it was given.
func TestSaltErrorDoesNotEchoTheSeed(t *testing.T) {
	short := canarySeed()[:31]
	_, err := derivedSalt{}.Salt(short, [32]byte{1}, "11111111-1111-4111-8111-111111111111")
	if err == nil {
		t.Fatal("a 31-byte seed derived a salt")
	}
	assertNoCanary(t, "the salt error", err.Error())
}

// The model that Terraform stores in state has no field for a secret, so a
// canary cannot reach a state file by construction. This keeps it that way.
func TestStateModelHasNoSecretField(t *testing.T) {
	fields := map[string]bool{
		"id": true, "wallet_path": true, "chain": true, "mailboxes": true, "image": true,
		"cpu_millicores": true, "ram_mb": true, "storage_gb": true, "duration_blocks": true,
		"zone": true, "lease_id": true, "spec_hash": true,
		// Public values: the chain's genesis hash and a flag. Neither is a secret.
		"genesis": true, "accept_genesis": true,
	}
	typ := reflect.TypeOf(workloadModel{})
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("tfsdk")
		if !fields[tag] {
			t.Fatalf("the state model has an unexpected field %q; a secret must never be stored", tag)
		}
	}
}
