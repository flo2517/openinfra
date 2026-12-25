package queuenode

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/queuestore"
)

// hungPeer is a replica that accepts a call and never answers it. It returns the status gRPC gives for a
// deadline, not context's error, as the real client does (QG108).
type hungPeer struct {
	RepairPeer
	calls atomic.Int32
}

func (h *hungPeer) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	h.calls.Add(1)
	<-ctx.Done()
	return queuestore.RepairAnswer{}, false, status.Error(codes.DeadlineExceeded, "deadline exceeded")
}

func (h *hungPeer) Read(ctx context.Context, q RepairQuery) ([]RepairBody, error) {
	h.calls.Add(1)
	<-ctx.Done()
	return nil, status.Error(codes.DeadlineExceeded, "deadline exceeded")
}

// QG108 with the real client's status: a hung replica is asked once in a round, not once per sequence, and
// the repair still completes with the other three of four answering.
func TestHungReplicaIsSkippedForTheRound(t *testing.T) {
	if testing.Short() {
		t.Skip("waits one peer timeout")
	}
	w := newRepairWorld(t, 3)
	store := newBehindStore(t)
	r := w.behind(t, store)
	hung := &hungPeer{RepairPeer: r.Peers[0]}
	r.Peers[0] = hung
	start := time.Now()
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 3); err != nil {
		t.Fatalf("repair with one hung replica: %v", err)
	}
	if got := hung.calls.Load(); got != 1 {
		t.Fatalf("the hung replica was asked %d times in one round, want 1 (then skipped)", got)
	}
	if took := time.Since(start); took > 2*RepairPeerTimeout+time.Second {
		t.Fatalf("the round took %s: a hung replica costs more than one timeout", took)
	}
}
