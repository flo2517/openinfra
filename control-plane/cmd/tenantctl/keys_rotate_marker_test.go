package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The marker is replaced by a new file, never rewritten in place: a crash in
// the middle of an in-place write leaves a truncated record that blocks reruns.
func TestRotationMarkerIsReplacedAtomically(t *testing.T) {
	newPath := filepath.Join(t.TempDir(), "key.new")
	if err := writeRotationMarker(newPath, rotationMarker{}); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(rotationMarkerPath(newPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRotationMarker(newPath, rotationMarker{}); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(rotationMarkerPath(newPath))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("the marker was rewritten in place")
	}
	if _, err := readRotationMarker(newPath); err != nil {
		t.Fatalf("the marker must read back: %v", err)
	}
}
