package tenantwallet

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantkeystore"
)

func refusePassphrase(string) ([]byte, error) {
	panic("no passphrase should be asked for a plaintext seed")
}

func TestLoadSeedAcceptsAPlaintextSeedAt0600WithTheWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenant.key")
	want := bytes.Repeat([]byte{7}, tenantkeystore.SeedLen)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	got, err := LoadSeed(path, refusePassphrase, &warn)
	if err != nil {
		t.Fatalf("LoadSeed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the seed bytes changed on load")
	}
	if !strings.Contains(warn.String(), "is a plaintext seed") {
		t.Fatalf("no plaintext warning: %q", warn.String())
	}
}

func TestLoadSeedRefusesAGroupOrOtherReadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenant.key")
	if err := os.WriteFile(path, make([]byte, tenantkeystore.SeedLen), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadSeed(path, refusePassphrase, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "must not be readable by group or others") {
		t.Fatalf("a 0644 seed was not refused: %v", err)
	}
}

func TestLoadSeedRefusesAWrongLengthPlaintext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenant.key")
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSeed(path, refusePassphrase, &bytes.Buffer{}); err == nil {
		t.Fatal("a 5-byte file was accepted as a seed")
	}
}
