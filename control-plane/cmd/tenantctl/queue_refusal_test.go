package main

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A removed reader: a quorum of replicas refuse its key as not listed. The refusal names that first, with each
// replica's reason, and does not read as a missing message.
func TestARemovedReaderIsNamedAsRemovedFirst(t *testing.T) {
	var reasons []string
	for i := 0; i < 5; i++ {
		err := status.Error(codes.PermissionDenied, notAListed)
		reasons = append(reasons, "replica"+string(rune('a'+i))+": "+err.Error())
	}
	err := handoverRefusal(11, 3, 5, reasons)
	if err == nil {
		t.Fatal("a removed reader must be refused")
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "refused: "+notAListed) {
		t.Fatalf("the first line must name the removal, got %q", msg)
	}
	if strings.Contains(msg, "no replica returns it") {
		t.Fatalf("a removed reader must not read as a missing message: %q", msg)
	}
	if !strings.Contains(msg, "replicas said: ") || !strings.Contains(msg, "replicaa: ") {
		t.Fatalf("each replica's reason must be kept: %q", msg)
	}
}

// Replicas that really lack the entry: no reason says the key is not listed, so the refusal says the entry is
// missing, and keeps each replica's own answer.
func TestReplicasReallyMissingTheEntryAreSaidSo(t *testing.T) {
	reasons := []string{
		"replicaa: does not hold sequence 11",
		"replicab: does not hold sequence 11",
		"replicac: does not hold sequence 11",
		"replicad: does not hold sequence 11",
		"replicae: does not hold sequence 11",
	}
	msg := handoverRefusal(11, 3, 5, reasons).Error()
	if !strings.HasPrefix(msg, "refused: sequence 11 is opened and no replica returns it") {
		t.Fatalf("a missing entry must be said as missing, got %q", msg)
	}
	if strings.Contains(msg, notAListed) {
		t.Fatalf("no replica said the key is not listed, but the refusal names it: %q", msg)
	}
	if !strings.Contains(msg, "replicaa: does not hold sequence 11") {
		t.Fatalf("each replica's reason must be kept: %q", msg)
	}
}

// Fewer than a quorum saying "not listed" is not a removal: the refusal is the missing-entry one, with all reasons.
func TestAMinorityOfNotListedRepliesIsNotARemoval(t *testing.T) {
	reasons := []string{
		"replicaa: " + notAListed,
		"replicab: " + notAListed,
		"replicac: does not hold sequence 11",
		"replicad: does not hold sequence 11",
		"replicae: does not hold sequence 11",
	}
	msg := handoverRefusal(11, 3, 5, reasons).Error()
	if strings.HasPrefix(msg, "refused: "+notAListed) {
		t.Fatalf("two of five replicas must not be read as a removal: %q", msg)
	}
	if !strings.Contains(msg, "replicaa: "+notAListed) {
		t.Fatalf("the minority's reason must still be kept: %q", msg)
	}
}
