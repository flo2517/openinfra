package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The command prints the chain account and the composite public key, and
// nothing secret: no seed bytes appear in its output.
func TestAccountPublicKeyPrintsPublicValuesOnly(t *testing.T) {
	dir := t.TempDir()
	wallet := filepath.Join(dir, "tenant.key")
	seed := bytes.Repeat([]byte{7}, 32)
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runAccountPublicKey([]string{"--wallet", wallet}, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 lines, got %q", out.String())
	}
	if !strings.HasPrefix(lines[0], "account: ") || len(strings.TrimPrefix(lines[0], "account: ")) != 64 {
		t.Fatalf("bad account line %q", lines[0])
	}
	pub := strings.TrimPrefix(lines[1], "composite_public_key: ")
	if raw, err := hex.DecodeString(pub); err != nil || len(raw) != 1984 {
		t.Fatalf("composite public key: want 1984 bytes of hex, got %d (%v)", len(raw), err)
	}
	if !strings.HasPrefix(lines[2], "producer_id: ") || len(strings.TrimPrefix(lines[2], "producer_id: ")) != 64 {
		t.Fatalf("bad producer_id line %q", lines[2])
	}
	if strings.Contains(out.String(), hex.EncodeToString(seed)) {
		t.Fatal("the output contains the seed")
	}
}

func TestAccountPublicKeyNeedsTheWallet(t *testing.T) {
	if err := runAccountPublicKey(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("want an error without --wallet")
	}
}
