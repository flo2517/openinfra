package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// The storage client key comes back from the root alone, and keygen never
// writes over a key file: a random key lost that way could not be recovered.
func TestObjectKeygenDerivesTheKeyFromTheRoot(t *testing.T) {
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "root.seed")
	if err := root.Save(rootPath); err != nil {
		t.Fatal(err)
	}
	seed, err := root.StorageClientSeed()
	if err != nil {
		t.Fatal(err)
	}
	public := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))

	previous := stdinReader
	t.Cleanup(func() { stdinReader = previous })
	keygen := func(out string) (string, error) {
		stdinReader = bufio.NewReader(strings.NewReader("a passphrase\na passphrase\n"))
		var stdout, stderr bytes.Buffer
		err := runObject([]string{"keygen", "--root", rootPath, "--out", out}, &stdout, &stderr)
		return stdout.String(), err
	}

	first := filepath.Join(dir, "storage.key")
	for _, out := range []string{first, filepath.Join(dir, "again.key")} {
		printed, err := keygen(out)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(printed, public) {
			t.Fatalf("keygen printed %q, want the key %s", printed, public)
		}
	}
	before, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keygen(first); err == nil {
		t.Fatal("keygen must not overwrite a key file")
	}
	after, err := os.ReadFile(first)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the key file changed: %v", err)
	}
}
