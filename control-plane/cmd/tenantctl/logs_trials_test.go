package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// SG108: a read that verified nothing must not write a progress point, so no later run is broken by a point at sequence 0.
func TestASilentReadWritesNoProgressPoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	var stderr bytes.Buffer
	if err := applyProgress(path, [32]byte{1}, 7, "stdout", logReport{Started: false}, false, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a read that verified nothing wrote a progress file: %v", err)
	}
}

// SG111a: the same last sequence sealed under another link is an alarm, and the progress file is kept.
func TestASameSequenceWithAnotherLinkAlarmsAndKeepsTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	genesis := [32]byte{1}
	first := logReport{Started: true, From: 0, Last: 5, Spans: []linkSpan{{First: 0, Last: 5, Link: [32]byte{9}}}}
	var stderr bytes.Buffer
	if err := applyProgress(path, genesis, 7, "stdout", first, false, &stderr); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := logReport{Started: true, From: 0, Last: 5, Spans: []linkSpan{{First: 0, Last: 5, Link: [32]byte{8}}}}
	err = applyProgress(path, genesis, 7, "stdout", other, false, &stderr)
	if err == nil {
		t.Fatal("the same sequence under another link did not alarm")
	}
	if code := err.(exitCodeError).code; code != 5 {
		t.Fatalf("exit code %d, want 5", code)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("the progress file changed after an alarm")
	}
}

// SG109: a silent stream (no batch, no head) is not a cut: the progress is left alone and nothing alarms.
func TestASilentStreamIsNotACut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	var stderr bytes.Buffer
	if err := applyProgress(path, [32]byte{1}, 7, "stdout", logReport{}, false, &stderr); err != nil {
		t.Fatal(err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("a silent stream printed: %q", stderr.String())
	}
}
