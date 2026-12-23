package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/observationbatch"
)

func headRustVector(t *testing.T) ([]byte, []byte) {
	t.Helper()
	blob, err := os.ReadFile("../../internal/observationbatch/testdata/head_rust_v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	keyHex, err := os.ReadFile("../../internal/observationbatch/testdata/head_rust_v2.pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(keyHex)))
	if err != nil {
		t.Fatal(err)
	}
	return blob, pub
}

// A head the Agent wrote is read from the folder, verified, and kept; a bad one is counted.
func TestReadHeadsKeepsVerifiedAndCountsRefused(t *testing.T) {
	blob, pub := headRustVector(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.head"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 1
	if err := os.WriteFile(filepath.Join(dir, "bad.head"), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	heads, refused, err := readHeads(dir, 42, observationbatch.StreamStdout, pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 1 || refused != 1 {
		t.Fatalf("heads %d refused %d", len(heads), refused)
	}
	other, _, err := readHeads(dir, 7, observationbatch.StreamStdout, pub)
	if err != nil || len(other) != 0 {
		t.Fatalf("another lease's head was kept: %d, %v", len(other), err)
	}
}

func TestReportHeadsNeverSaysComplete(t *testing.T) {
	head := observationbatch.Head{Height: 1_000, Covered: &observationbatch.HeadCover{LastSequence: 7, Link: [32]byte{9}}}
	span := linkSpan{First: 0, Last: 7, Link: [32]byte{9}}
	cases := []struct {
		name    string
		heads   []observationbatch.Head
		refused int
		found   logReport
		height  uint64
		want    string
	}{
		{"none", nil, 0, logReport{}, 1_000, "no signed head is readable"},
		{"stale", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{span}, Last: 7}, 1_000 + observationbatch.HeadMaxAgeBlocks + 1, "limit 40"},
		{"fresh and matching", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{span}, Last: 7}, 1_005, "covers the newest verified batch"},
		{"tail hidden", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{{Last: 5, Link: [32]byte{1}}}, Last: 5}, 1_005, "the tail is not verified"},
		{"link differs", []observationbatch.Head{head}, 0, logReport{Spans: []linkSpan{{Last: 7, Link: [32]byte{1}}}, Last: 7}, 1_005, "the batches and the head disagree"},
		{"refused counted", []observationbatch.Head{head}, 2, logReport{Spans: []linkSpan{span}, Last: 7}, 1_005, "2 signed head(s) did not verify"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			reportHeads(&out, c.heads, c.refused, c.found, c.height)
			text := out.String()
			if !strings.Contains(text, c.want) {
				t.Fatalf("want %q in:\n%s", c.want, text)
			}
			if strings.Contains(text, "complete") && !strings.Contains(text, "not") {
				t.Fatalf("the report claims completeness:\n%s", text)
			}
		})
	}
}
