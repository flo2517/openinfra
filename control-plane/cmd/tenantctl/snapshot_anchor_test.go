package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAnchorRefusesToReplaceAnEarlierAnchor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "anchor.json")
	first := snapshotAnchor{SnapshotID: "aa", Chunks: 1}
	if err := writeAnchor(path, first); err != nil {
		t.Fatalf("a new anchor must be written: %v", err)
	}
	second := snapshotAnchor{SnapshotID: "bb", Chunks: 2}
	err := writeAnchor(path, second)
	if err == nil {
		t.Fatal("an existing anchor must not be replaced")
	}
	if !strings.Contains(err.Error(), `"snapshot_id": "bb"`) || !strings.Contains(err.Error(), `"chunks": 2`) {
		t.Fatalf("the error must carry the uploaded snapshot's anchor, got %v", err)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(raw), `"snapshot_id": "aa"`) {
		t.Fatalf("the earlier anchor was changed: %s", raw)
	}
}

// An existing --anchor-out is refused before any other file is read, so before the upload.
func TestSnapshotCreateRefusesAnExistingAnchorFirst(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "anchor.json")
	if err := os.WriteFile(path, []byte("earlier"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	args := []string{"--anchor-out", path, "--chain", "http://127.0.0.1:1", "--nodes", "n"}
	for _, name := range []string{"snapshot-key", "key", "root", "vault", "index", "stream"} {
		args = append(args, "--"+name, missing)
	}
	err := snapshotRun("create", args, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--anchor-out") {
		t.Fatalf("got %v, want a refusal of --anchor-out", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "earlier" {
		t.Fatalf("the earlier anchor was changed: %s", raw)
	}
}
