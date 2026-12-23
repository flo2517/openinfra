package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/observationbatch"
)

// SG13: two different batches starting at one sequence are a fork, refused by name; the same
// batch twice is not.
func TestCheckNoForkRefusesTwoBranchesAtOneSequence(t *testing.T) {
	a := observationbatch.Sealed{Header: observationbatch.Header{FirstSequence: 4, Segment: observationbatch.Segment{ID: [16]byte{1}}}, Envelope: []byte("a")}
	b := observationbatch.Sealed{Header: observationbatch.Header{FirstSequence: 4, Segment: observationbatch.Segment{ID: [16]byte{2}}}, Envelope: []byte("b")}
	err := checkNoFork([]observationbatch.Sealed{a, b})
	if err == nil || !strings.Contains(err.Error(), "fork at sequence 4") {
		t.Fatalf("a fork was not refused by name: %v", err)
	}
	if err := checkNoFork([]observationbatch.Sealed{a, a}); err != nil {
		t.Fatalf("the same batch twice is not a fork: %v", err)
	}
}
