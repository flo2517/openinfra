package queuenode

import (
	"context"
	"testing"

	"github.com/openinfra/network/internal/queuestore"
)

// sweptBelow is a peer that has swept every sequence up to and including `end`: it answers not held there.
type sweptBelow struct {
	RepairPeer
	end uint64
}

func (m sweptBelow) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	if q.Sequence <= m.end {
		return queuestore.RepairAnswer{}, false, nil
	}
	return m.RepairPeer.Answer(ctx, q)
}

func (m sweptBelow) Read(ctx context.Context, q RepairQuery) ([]RepairBody, error) {
	if q.Sequence <= m.end {
		return nil, nil
	}
	return m.RepairPeer.Read(ctx, q)
}

// A replica whose tip is exactly the last entry its peers swept catches up on the entries after it, instead of
// stopping at its own tip (QG165).
func TestAReplicaAtTheSweptEdgeCatchesUp(t *testing.T) {
	const n = 20
	w := newRepairWorld(t, n)
	st := newBehindStore(t)
	r := w.behind(t, st)
	// The replica holds 1..10 through a repair of its own, then the peers keep 11..n only.
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 10); err != nil {
		t.Fatalf("seed: %v", err)
	}
	swept := make([]RepairPeer, 0, len(r.Peers))
	for _, p := range r.Peers {
		swept = append(swept, sweptBelow{p, 10})
	}
	r.Peers = swept
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 10, 20); err != nil {
		t.Fatalf("repair from the swept tip: %v", err)
	}
	if got := st.Tip(w.queueID, w.producerKey()); got != n {
		t.Fatalf("tip = %d, want %d: the replica stopped at its own swept tip", got, n)
	}
}
