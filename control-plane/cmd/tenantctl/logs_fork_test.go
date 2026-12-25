package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/observationbatch"
)

func forkBatch(seq uint64, seg byte, envelope string) observationbatch.Sealed {
	return observationbatch.Sealed{
		Header:   observationbatch.Header{FirstSequence: seq, Segment: observationbatch.Segment{ID: [16]byte{seg}}},
		Envelope: []byte(envelope),
	}
}

// SG13: two different batches starting at one sequence are a fork, refused by name; the same
// batch twice is not.
func TestFindForksRefusesAnUnnamedFork(t *testing.T) {
	a := forkBatch(4, 1, "a")
	b := forkBatch(4, 2, "b")
	_, err := findForks([]observationbatch.Sealed{a, b}, nil)
	if err == nil || !strings.Contains(err.Error(), "fork at sequence 4") {
		t.Fatalf("a fork was not refused by name: %v", err)
	}
	if _, err := findForks([]observationbatch.Sealed{a, a}, nil); err != nil {
		t.Fatalf("the same batch twice is not a fork: %v", err)
	}
}

// SG6: a consent names one fork (sequence and both segments, either order); it does not cover
// another sequence or another pair of segments.
func TestConsentCoversOnlyTheNamedFork(t *testing.T) {
	a := forkBatch(4, 1, "a")
	b := forkBatch(4, 2, "b")
	list := []observationbatch.Sealed{a, b}
	named, err := parseForkConsent("4:" + hex16(1) + ":" + hex16(2))
	if err != nil {
		t.Fatal(err)
	}
	forks, err := findForks(list, []ForkConsent{named})
	if err != nil || len(forks) != 1 {
		t.Fatalf("the named fork was not accepted: %d forks, %v", len(forks), err)
	}
	swapped, err := parseForkConsent("4:" + hex16(2) + ":" + hex16(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := findForks(list, []ForkConsent{swapped}); err != nil {
		t.Fatalf("the segments in the other order should match: %v", err)
	}
	otherSeq, _ := parseForkConsent("5:" + hex16(1) + ":" + hex16(2))
	if _, err := findForks(list, []ForkConsent{otherSeq}); err == nil {
		t.Fatal("a consent for another sequence accepted the fork")
	}
	otherSeg, _ := parseForkConsent("4:" + hex16(1) + ":" + hex16(3))
	if _, err := findForks(list, []ForkConsent{otherSeg}); err == nil {
		t.Fatal("a consent for other segments accepted the fork")
	}
}

func TestParseForkConsentRefusesBadInput(t *testing.T) {
	for _, bad := range []string{"", "4", "x:" + hex16(1) + ":" + hex16(2), "4:" + hex16(1) + ":" + hex16(1), "4:zz:" + hex16(2)} {
		if _, err := parseForkConsent(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// hex16 is the hex of the segment [16]byte{b, 0, ...}, as the batch fixtures use.
func hex16(b byte) string {
	const digits = "0123456789abcdef"
	out := []byte{digits[b>>4], digits[b&0x0f]}
	for i := 1; i < 16; i++ {
		out = append(out, '0', '0')
	}
	return string(out)
}

// SG14: a file whose signature does not verify is refused before the fork check, so an unsigned
// file cannot make the reader accuse the provider of a fork.
func TestUnsignedBatchesAreRefusedNotForked(t *testing.T) {
	dir := t.TempDir()
	pub := make([]byte, 1984) // any key: the signatures below do not verify under it
	for i, seg := range []byte{1, 2} {
		blob, err := observationbatch.MarshalSealed(observationbatch.Sealed{
			Header: observationbatch.Header{LeaseID: 42, Stream: observationbatch.StreamStdout, FirstSequence: 4, LastSequence: 4, Segment: observationbatch.Segment{ID: [16]byte{seg}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(dir, string(rune('a'+i))+".sealed")
		if err := os.WriteFile(name, blob, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, forks, err := readSealedBatchesConsent(dir, 42, observationbatch.StreamStdout, []keyedSigner{{composite: pub}}, nil)
	if err == nil || !strings.Contains(err.Error(), "before any fork check") {
		t.Fatalf("unsigned batches were not refused before the fork check: forks %d, err %v", len(forks), err)
	}
}
