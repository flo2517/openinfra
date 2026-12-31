package main

import (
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
	if !strings.Contains(err.Error(), "bb") {
		t.Fatalf("the error must name the uploaded snapshot, got %v", err)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(raw), `"snapshot_id": "aa"`) {
		t.Fatalf("the earlier anchor was changed: %s", raw)
	}
}
