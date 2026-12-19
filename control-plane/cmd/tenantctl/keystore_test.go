package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantkeystore"
)

func TestLoadWalletSeedRefusesGroupOrOtherReadable(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o644, 0o666} {
		path := filepath.Join(t.TempDir(), "tenant.key")
		if err := os.WriteFile(path, make([]byte, tenantkeystore.SeedLen), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := loadWalletSeed(path)
		if err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("mode %04o: want refusal naming the path, got %v", mode, err)
		}
	}
}

func TestLoadWalletSeedAcceptsLegacyPlaintextAt0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenant.key")
	want := make([]byte, tenantkeystore.SeedLen)
	for i := range want {
		want[i] = byte(i + 1)
	}
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadWalletSeed(path)
	if err != nil {
		t.Fatalf("legacy seed: %v", err)
	}
	if string(got) != string(want) {
		t.Fatal("legacy seed read back differently")
	}
}

func TestLoadWalletSeedRejectsWrongSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenant.key")
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWalletSeed(path); err == nil {
		t.Fatal("5-byte file accepted as a seed")
	}
}

func TestWriteAtomicRefusesOverwriteWithoutReplace(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "tenant.key")
	if err := os.WriteFile(dest, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(dest, []byte("new"), false); err == nil {
		t.Fatal("existing keystore overwritten without replace")
	}
	got, _ := os.ReadFile(dest)
	if string(got) != "existing" {
		t.Fatal("existing file changed on refused write")
	}
}

func TestWriteAtomicCreates0600(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "new.key")
	if err := writeAtomic(dest, []byte("{}"), false); err != nil {
		t.Fatalf("writeAtomic: %v", err)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o, want 0600", info.Mode().Perm())
	}
}
