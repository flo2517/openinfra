package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
	heads, refused, err := readHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa))
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 1 || refused != 1 {
		t.Fatalf("heads %d refused %d", len(heads), refused)
	}
	other, _, err := readHeads(dir, 7, observationbatch.StreamStdout, pub, filled(0xaa))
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

// SG15: a head of another chain (another genesis) is refused, even with a valid signature.
func TestReadHeadsRefusesAnotherGenesis(t *testing.T) {
	blob, pub := headRustVector(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "head.head"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	heads, refused, err := readHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0x01))
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 0 || refused != 1 {
		t.Fatalf("a head of another chain was kept: %d kept, %d refused", len(heads), refused)
	}
}

func filled(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

// SG18: two verified heads of one segment that disagree at one sequence are reported as proof.
func TestReportHeadsShowsTwoHeadsThatDisagree(t *testing.T) {
	seg := [16]byte{7}
	a := observationbatch.Head{Segment: seg, Height: 100, Covered: &observationbatch.HeadCover{LastSequence: 9, Link: [32]byte{1}}}
	b := observationbatch.Head{Segment: seg, Height: 120, Covered: &observationbatch.HeadCover{LastSequence: 9, Link: [32]byte{2}}}
	var out bytes.Buffer
	reportHeads(&out, []observationbatch.Head{a, b}, 0, logReport{Spans: []linkSpan{{Last: 9, Link: [32]byte{2}}}, Last: 9}, 120)
	if !strings.Contains(out.String(), "disagree at sequence 9") {
		t.Fatalf("two disagreeing heads were not reported:\n%s", out.String())
	}
}

// SG19: junk head names with a huge height must not push out the good heads of the segment.
func TestReadHeadsGoesDownTheNamesPastJunk(t *testing.T) {
	blob, pub := headRustVector(t)
	dir := t.TempDir()
	junk := []byte("not a head")
	for i := 0; i < 5; i++ {
		name := "head-18446744073709551615-" + strings.Repeat("0", 19) + string(rune('0'+i)) + ".head"
		if err := os.WriteFile(filepath.Join(dir, name), junk, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		name := "head-" + strings.Repeat("0", 19) + string(rune('0'+i)) + "-none.head"
		if err := os.WriteFile(filepath.Join(dir, name), blob, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	heads, _, err := readHeads(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa))
	if err != nil {
		t.Fatal(err)
	}
	if len(heads) != 3 {
		t.Fatalf("the good heads were pushed out by junk names: %d kept", len(heads))
	}
}

// fakeRPC answers chain_getBlockHash with a fixed hash.
type fakeRPC struct{ hash [32]byte }

func (f fakeRPC) Call(method string, params ...any) (json.RawMessage, error) {
	return json.Marshal("0x" + hex.EncodeToString(f.hash[:]))
}

// SG20: a head far above the finalized height is refused; one within the slack is set aside.
func TestHeadsFarAheadAreRefusedAndNearOnesUnchecked(t *testing.T) {
	far := observationbatch.Head{Height: 1_000 + headAheadSlack + 1}
	near := observationbatch.Head{Height: 1_000 + 1}
	checked, unchecked, refused, err := headsOnChain(fakeRPC{}, []observationbatch.Head{far, near}, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(checked) != 0 || unchecked != 1 || refused != 1 {
		t.Fatalf("checked %d, unchecked %d, refused %d", len(checked), unchecked, refused)
	}
}

// SG18: a read whose newest checked head is lower than one seen before raises an alert.
func TestProgressAlertsWhenAHeadWasWithheld(t *testing.T) {
	span := linkSpan{First: 0, Last: 7, Link: [32]byte{9}}
	prev := &verifiedPoint{LastSequence: 7, LastLinkHex: hex.EncodeToString(span.Link[:]), HeadHeight: 500}
	alerts := progressAlerts(prev, logReport{Started: true, Spans: []linkSpan{span}, Last: 7, HeadHeight: 0}, false)
	if len(alerts) != 1 || !strings.Contains(alerts[0], "a head was withheld") {
		t.Fatalf("a withheld head was not alerted: %v", alerts)
	}
	if alerts := progressAlerts(prev, logReport{Started: true, Spans: []linkSpan{span}, Last: 7, HeadHeight: 500}, false); len(alerts) != 0 {
		t.Fatalf("an unchanged head alerted: %v", alerts)
	}
}

// The old-heads listing keeps the newest verified heads per segment and never the progress head.
func TestOldHeadNamesKeepsNewestAndTheProgressHead(t *testing.T) {
	blob, pub := headRustVector(t)
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		name := "head-" + strings.Repeat("0", 19) + string(rune('0'+i)) + "-none.head"
		if err := os.WriteFile(filepath.Join(dir, name), blob, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names, err := oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), 3, 0)
	if err != nil || len(names) != 0 {
		t.Fatalf("with three kept, nothing is old: %v %v", names, err)
	}
	names, err = oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), 2, 0)
	if err != nil || len(names) != 1 {
		t.Fatalf("keeping two of three leaves one old head: %v %v", names, err)
	}
	// All three have the same signed height (1234): keeping only the progress height keeps them all.
	names, err = oldHeadNames(dir, 42, observationbatch.StreamStdout, pub, filled(0xaa), 2, 1234)
	if err != nil || len(names) != 0 {
		t.Fatalf("the progress head was listed for removal: %v %v", names, err)
	}
}
