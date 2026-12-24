package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// A grant written by write-grant opens, for the same key, to the terms it was issued with; another
// key does not open it. The seed is a legacy plaintext seed at 0600, as the keystore's test uses.
func TestWriteGrantFileOpensToItsTermsForTheKeyOnly(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "tenant.key")
	seed := make([]byte, tenantkeystore.SeedLen)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	if err := os.WriteFile(keyPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	genesis := strings.Repeat("aa", 32)
	agent := strings.Repeat("bb", 32)
	node := strings.Repeat("cc", 32)
	out := filepath.Join(dir, "grant.json")
	var stdout, stderr bytes.Buffer
	err := runWriteGrantIssue([]string{
		"--key", keyPath, "--genesis", genesis, "--lease", "42", "--agent", agent,
		"--streams", "stdout,stderr", "--max-day-bytes", "1000000", "--max-total-bytes", "9000000",
		"--expiry", "5000", "--nodes", node, "--out", out,
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("write-grant: %v (%s)", err, stderr.String())
	}
	grant, err := readGrantFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var pinned [32]byte
	for i := range pinned {
		pinned[i] = 0xaa
	}
	_, gk, err := grantedWriteKey(keyPath, pinned)
	if err != nil {
		t.Fatal(err)
	}
	defer gk.Wipe()
	terms, err := tenantobjects.OpenWriteGrant(grant, gk.PublicKey())
	if err != nil {
		t.Fatalf("the grant does not open for its key: %v", err)
	}
	if terms.Lease != 42 || terms.ExpiryHeight != 5000 || terms.MaxDayBytes != 1_000_000 || terms.MaxTotalBytes != 9_000_000 ||
		terms.Streams != tenantobjects.WriteStreamStdout|tenantobjects.WriteStreamStderr ||
		hex.EncodeToString(terms.Agent[:]) != agent || len(terms.Nodes) != 1 {
		t.Fatalf("the terms changed: %+v", terms)
	}
	other := make([]byte, len(gk.PublicKey()))
	if _, err := tenantobjects.OpenWriteGrant(grant, other); err == nil {
		t.Fatal("a grant opened for another key")
	}
}

// Bad input is refused before anything is written.
func TestWriteGrantRefusesBadInput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := runWriteGrantIssue([]string{"--key", "k", "--genesis", "zz", "--out", "o"}, &stdout, &stderr); err == nil {
		t.Fatal("a genesis that is not hex was accepted")
	}
	if _, err := parseStreams("stdout,tapes"); err == nil {
		t.Fatal("an unknown stream was accepted")
	}
}
