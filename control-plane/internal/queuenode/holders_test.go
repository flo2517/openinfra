package queuenode

import (
	"context"
	"testing"
)

// Holders counts only the peers that hold the sequence and answer it; a down peer and a peer that does not
// hold it count for nothing. The behind check reads this count to decide whether a quorum is ahead.
func TestHoldersCountsThePeersThatHoldTheSequence(t *testing.T) {
	w := newRepairWorld(t, 1)
	r := w.behind(t, newBehindStore(t))
	ctx := context.Background()
	held, err := r.Holders(ctx, w.queueID, w.producerKey(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if held != len(w.peers) {
		t.Fatalf("%d of %d peers hold sequence 1", held, len(w.peers))
	}
	w.peers[0].down = true
	w.peers[1].down = true
	held, err = r.Holders(ctx, w.queueID, w.producerKey(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if held != len(w.peers)-2 {
		t.Fatalf("%d peers counted with two down, want %d", held, len(w.peers)-2)
	}
	held, err = r.Holders(ctx, w.queueID, w.producerKey(), 999)
	if err != nil {
		t.Fatal(err)
	}
	if held != 0 {
		t.Fatalf("%d peers claim sequence 999, which nobody holds", held)
	}
}
