package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// A grant written to an existing --out path replaces the file whole: the old
// file is not reopened and truncated in place, and the result is owner-only.
func TestGrantOutReplacesTheExistingFileWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant.bin")
	if err := os.WriteFile(path, []byte("an earlier grant"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	grant := []byte("the new grant")
	if err := writeFileDurable(path, grant); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("the grant was written into the old file in place")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, grant) {
		t.Fatalf("content = %q, want %q", got, grant)
	}
	if mode := after.Mode().Perm(); mode != 0o600 {
		t.Fatalf("mode = %o, want 600", mode)
	}
}
