package queuenode

import (
	"context"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuestore"
)

// waitTarget is the W-th lowest answer height: one far-ahead answer does not move it (QG122).
func TestWaitTargetIgnoresOneFarAheadAnswer(t *testing.T) {
	answers := []queuestore.RepairAnswer{{Height: 1000}, {Height: 1 << 40}, {Height: 1000}, {Height: 1000}}
	if got := waitTarget(answers, 3); got != 1000 {
		t.Fatalf("wait target %d, want 1000 (the third lowest)", got)
	}
	if got := waitTarget(answers[:2], 3); got != 0 {
		t.Fatalf("fewer than W answers gave a target %d, want 0", got)
	}
}

// One replica that signs a height far ahead does not make a repair wait for its own head (QG122).
func TestFarAheadReplicaDoesNotSlowTheRepair(t *testing.T) {
	w := newRepairWorld(t, 3)
	store := newBehindStore(t)
	r := w.behind(t, store)
	w.peers[0].height = 1 << 40
	start := time.Now()
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 3); err != nil {
		t.Fatalf("repair with one far-ahead replica: %v", err)
	}
	if took := time.Since(start); took > RepairPeerTimeout {
		t.Fatalf("the repair waited %s for a far-ahead replica", took)
	}
}
