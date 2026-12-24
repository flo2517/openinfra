package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckConfigDiffIDsNeedsAtLeastOneID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	good := `{"rootfs":{"type":"layers","diff_ids":["sha256:aa","sha256:bb"]}}`
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkConfigDiffIDs(path); err != nil {
		t.Fatalf("matching diff ids refused: %v", err)
	}
	none := `{"rootfs":{"type":"layers"}}`
	if err := os.WriteFile(path, []byte(none), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkConfigDiffIDs(path); err == nil {
		t.Fatal("a config without diff ids was accepted")
	}
}
