package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// SG113, option a: a silent node is kept as a marker with the height at which it went silent, the saved height
// never goes down, and while it is silent a lower head is not an alarm.
func TestASilentNodeIsMarkedUntilItAnswers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	genesis := [32]byte{1}
	span := []linkSpan{{First: 0, Last: 5, Link: [32]byte{9}}}
	var stderr bytes.Buffer

	first := logReport{Started: true, Last: 5, Spans: span, HeadHeight: 100, SilentNodes: []string{"n1:9"}}
	if err := applyProgress(path, genesis, 7, "stdout", first, false, &stderr); err != nil {
		t.Fatal(err)
	}
	p := findPoint(mustRead(t, path), hexOf(genesis), 7, "stdout")
	if p == nil || p.HeadHeight != 100 || len(p.SilentNodes) != 1 || p.SilentNodes[0].SinceHeight != 100 {
		t.Fatalf("the marker is not kept: %+v", p)
	}

	// Still silent, and the others are behind: saved height stays at 100, no alarm.
	behind := logReport{Started: true, Last: 5, Spans: span, HeadHeight: 80, SilentNodes: []string{"n1:9"}}
	if err := applyProgress(path, genesis, 7, "stdout", behind, false, &stderr); err != nil {
		t.Fatalf("a lower head from the others alarmed while a node was silent: %v", err)
	}
	p = findPoint(mustRead(t, path), hexOf(genesis), 7, "stdout")
	if p.HeadHeight != 100 || p.SilentNodes[0].SinceHeight != 100 {
		t.Fatalf("the saved height or the marker moved: %+v", p)
	}

	// The node answers again: the marker goes away.
	back := logReport{Started: true, Last: 5, Spans: span, HeadHeight: 120}
	if err := applyProgress(path, genesis, 7, "stdout", back, false, &stderr); err != nil {
		t.Fatal(err)
	}
	p = findPoint(mustRead(t, path), hexOf(genesis), 7, "stdout")
	if len(p.SilentNodes) != 0 || p.HeadHeight != 120 {
		t.Fatalf("the answered node is still marked: %+v", p)
	}
}

// Without a silent node, a lower head is still the alarm it was.
func TestAHeadRegressionIsAnAlarmWithoutASilentNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	genesis := [32]byte{1}
	span := []linkSpan{{First: 0, Last: 5, Link: [32]byte{9}}}
	var stderr bytes.Buffer
	if err := applyProgress(path, genesis, 7, "stdout", logReport{Started: true, Last: 5, Spans: span, HeadHeight: 100}, false, &stderr); err != nil {
		t.Fatal(err)
	}
	err := applyProgress(path, genesis, 7, "stdout", logReport{Started: true, Last: 5, Spans: span, HeadHeight: 80}, false, &stderr)
	if err == nil || err.(exitCodeError).code != 5 {
		t.Fatalf("a head regression without a silent node did not alarm: %v", err)
	}
}

// An older progress file with no marker still loads and is read as it was.
func TestAnOldProgressFileWithoutAMarkerLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	old := `{"version":1,"points":[{"genesis_hex":"` + hexOf([32]byte{1}) + `","lease_id":7,"stream":"stdout","first_sequence":0,"last_sequence":5,"last_link_hex":"` + hexOf([32]byte{9}) + `","head_height":100}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	p := findPoint(mustRead(t, path), hexOf([32]byte{1}), 7, "stdout")
	if p == nil || p.HeadHeight != 100 || len(p.SilentNodes) != 0 {
		t.Fatalf("an old file did not load: %+v", p)
	}
}

func mustRead(t *testing.T, path string) progressFile {
	t.Helper()
	file, err := readProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func hexOf(b [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 64)
	for _, x := range b {
		out = append(out, digits[x>>4], digits[x&15])
	}
	return string(out)
}
