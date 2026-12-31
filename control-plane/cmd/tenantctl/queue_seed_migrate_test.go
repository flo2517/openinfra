package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/tenantkeystore"
)

// Migrating a wallet seals the plaintext ML-DSA seed beside it with the same
// passphrase, so the sealed wallet does not refuse an unsealed seed file.
func TestMigrateMLDSASeedSealsAPlaintextSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.mldsa")
	seed := bytes.Repeat([]byte{7}, compositesig.MLDSASeedSize)
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	pass := []byte("correct horse")
	if err := migrateMLDSASeed(path, pass); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !tenantkeystore.IsEncrypted(blob) {
		t.Fatal("the ML-DSA seed is still plaintext after migrate")
	}
	got, err := tenantkeystore.Open(blob, pass)
	if err != nil {
		t.Fatalf("open the sealed seed: %v", err)
	}
	if !bytes.Equal(got, seed) {
		t.Fatal("the sealed seed does not hold the original seed")
	}
}

// A rerun after an interruption finds the seed sealed with the same passphrase
// and leaves it as it is; a different passphrase is refused, and nothing changes.
func TestMigrateMLDSASeedRerunsAndRefusesAnotherPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.mldsa")
	seed := bytes.Repeat([]byte{9}, compositesig.MLDSASeedSize)
	sealed, err := tenantkeystore.Seal(seed, []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateMLDSASeed(path, []byte("first")); err != nil {
		t.Fatalf("rerun with the same passphrase: %v", err)
	}
	if err := migrateMLDSASeed(path, []byte("second")); err == nil {
		t.Fatal("a different passphrase was accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, sealed) {
		t.Fatal("the sealed seed was changed")
	}
}

// A wallet without an ML-DSA seed beside it has nothing to migrate.
func TestMigrateMLDSASeedWithNoSeedFileDoesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.mldsa")
	if err := migrateMLDSASeed(path, []byte("pass")); err != nil {
		t.Fatalf("no seed file: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a seed file was created")
	}
}
