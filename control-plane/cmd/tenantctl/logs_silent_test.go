package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var silentSpan = []linkSpan{{First: 0, Last: 5, Link: [32]byte{9}}}

// seedHolders saves a point at height 100 served by h1.
func seedHolders(t *testing.T, path string) {
	t.Helper()
	first := logReport{Started: true, Last: 5, Spans: silentSpan, HeadHeight: 100, NodeHeight: map[string]uint64{"h1": 100}}
	if err := applyProgress(path, [32]byte{1}, 7, "stdout", first, false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

// SG115: a holder that answers without the head is a rollback: alarm, the file is kept.
func TestAHolderThatAnswersWithoutItsHeadIsARollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	seedHolders(t, path)
	back := logReport{Started: true, Last: 5, Spans: silentSpan, HeadHeight: 80, NodeHeight: map[string]uint64{"h2": 80}}
	err := applyProgress(path, [32]byte{1}, 7, "stdout", back, false, &bytes.Buffer{})
	if err == nil || err.(exitCodeError).code != 5 {
		t.Fatalf("a holder that answered without its head did not alarm: %v", err)
	}
}

// SG115: when every holder is silent, a lower head is explained: no alarm, nothing lowered, the holders named.
func TestASilentHolderExplainsALowerHeadWithoutAnAlarm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	seedHolders(t, path)
	read := logReport{Started: true, Last: 5, Spans: silentSpan, HeadHeight: 80, NodeHeight: map[string]uint64{"h2": 80}, SilentNodes: []string{"h1"}}
	notes, err := applyProgressNotes(path, [32]byte{1}, 7, "stdout", read, false, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("an explained head alarmed: %v", err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "h1") {
		t.Fatalf("the silent holder is not named: %v", notes)
	}
	p := findPoint(mustRead(t, path), hexOf([32]byte{1}), 7, "stdout")
	if p.HeadHeight != 100 || len(p.Holders) != 1 || p.Holders[0] != "h1" {
		t.Fatalf("the saved head or its holders moved: %+v", p)
	}
}

// SG113 and SG115: a shorter read while the holders are silent is explained too, and the progress is not lowered.
func TestAShorterReadWhileTheHoldersAreSilentIsNotAnAlarm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	seedHolders(t, path)
	short := logReport{Started: true, Last: 3, Spans: []linkSpan{{First: 0, Last: 3, Link: [32]byte{9}}}, HeadHeight: 80, NodeHeight: map[string]uint64{"h2": 80}, SilentNodes: []string{"h1"}}
	if _, err := applyProgressNotes(path, [32]byte{1}, 7, "stdout", short, false, &bytes.Buffer{}); err != nil {
		t.Fatalf("a shorter read with silent holders alarmed: %v", err)
	}
	p := findPoint(mustRead(t, path), hexOf([32]byte{1}), 7, "stdout")
	if p.LastSequence != 5 {
		t.Fatalf("the progress was lowered to %d", p.LastSequence)
	}
}

// SG115: after silentRunsLimit reads in a row, the customer is told to replace the silent node.
func TestALongSilenceAsksForANodeToBeReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	seedHolders(t, path)
	var last []string
	for i := 0; i < silentRunsLimit; i++ {
		read := logReport{Started: true, Last: 5, Spans: silentSpan, HeadHeight: 80, NodeHeight: map[string]uint64{"h2": 80}, SilentNodes: []string{"h1"}}
		notes, err := applyProgressNotes(path, [32]byte{1}, 7, "stdout", read, false, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		last = notes
	}
	if len(last) == 0 || !strings.Contains(last[len(last)-1], "replace") {
		t.Fatalf("no replacement note after %d reads: %v", silentRunsLimit, last)
	}
}

// SG115: a newer head replaces the holders with the nodes that served it.
func TestANewerHeadReplacesTheHolders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	seedHolders(t, path)
	newer := logReport{Started: true, Last: 5, Spans: silentSpan, HeadHeight: 120, NodeHeight: map[string]uint64{"h2": 120}}
	if _, err := applyProgressNotes(path, [32]byte{1}, 7, "stdout", newer, false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	p := findPoint(mustRead(t, path), hexOf([32]byte{1}), 7, "stdout")
	if p.HeadHeight != 120 || len(p.Holders) != 1 || p.Holders[0] != "h2" {
		t.Fatalf("the holders were not replaced: %+v", p)
	}
}

// An older progress file without holders still loads and checks as before.
func TestAnOldProgressFileWithoutHoldersLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	old := `{"version":1,"points":[{"genesis_hex":"` + hexOf([32]byte{1}) + `","lease_id":7,"stream":"stdout","first_sequence":0,"last_sequence":5,"last_link_hex":"` + hexOf([32]byte{9}) + `","head_height":100}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	p := findPoint(mustRead(t, path), hexOf([32]byte{1}), 7, "stdout")
	if p == nil || p.HeadHeight != 100 || len(p.Holders) != 0 {
		t.Fatalf("an old file did not load: %+v", p)
	}
	back := logReport{Started: true, Last: 5, Spans: silentSpan, HeadHeight: 80}
	if err := applyProgress(path, [32]byte{1}, 7, "stdout", back, false, &bytes.Buffer{}); err == nil {
		t.Fatal("a lower head on an old file did not alarm as before")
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
