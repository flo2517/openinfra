package main

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A replica whose queue is full is reported as full, with the way space comes back; a replica that fails any
// other way keeps its own reason.
func TestFullReplicaIsReportedAsFullNotAsFailed(t *testing.T) {
	full := status.Error(codes.ResourceExhausted, "RESOURCE_EXHAUSTED: queue cap reached")
	if got := replicaReason(full); got != fullReplicaReason {
		t.Fatalf("a full replica must say queue full, got %q", got)
	}
	down := errors.New("connection refused")
	if got := replicaReason(down); got != "connection refused" {
		t.Fatalf("a node that is down keeps its own reason, got %q", got)
	}
}
