package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The record is replaced as a whole, and no temporary file is left next to it.
func TestWriteLogsRecordReplacesTheWholeRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "record.json")
	if err := writeLogsRecord(path, logsRecord{LeaseID: 7}); err != nil {
		t.Fatal(err)
	}
	if err := writeLogsRecord(path, logsRecord{LeaseID: 8}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "8") || strings.Contains(string(raw), "7") {
		t.Fatalf("the record must hold only the new lease: %s", raw)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("want only the record in the folder, got %d entries", len(entries))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o, want 0600", info.Mode().Perm())
	}
}
