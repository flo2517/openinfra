package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/storagerecord"
)

// A --logs submit with fewer than two storage nodes is refused before it pays; the same node twice counts once.
func TestTooFewStorageNodesRefusedBeforePaying(t *testing.T) {
	one := storagerecord.Record{Account: [32]byte{1}}
	two := storagerecord.Record{Account: [32]byte{2}}
	if err := checkLogNodeCount(nil); err == nil || !strings.Contains(err.Error(), "refused before paying") {
		t.Fatalf("no storage nodes passed: %v", err)
	}
	if err := checkLogNodeCount([]storagerecord.Record{one}); err == nil || !strings.Contains(err.Error(), "refused before paying") {
		t.Fatalf("one storage node passed: %v", err)
	}
	if err := checkLogNodeCount([]storagerecord.Record{one, one}); err == nil {
		t.Fatal("the same node twice counted as two")
	}
	if err := checkLogNodeCount([]storagerecord.Record{one, two}); err != nil {
		t.Fatalf("two storage nodes were refused: %v", err)
	}
}
