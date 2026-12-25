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

// QG138: an answer signed for an earlier challenge does not count for a new one. Replayed answers from
// every peer give a count of zero: nothing in them proves that a peer holds the sequence now.
func TestHoldersIgnoresAnswersForAnotherChallenge(t *testing.T) {
	w := newRepairWorld(t, 1)
	r := w.behind(t, newBehindStore(t))
	ctx := context.Background()
	for _, p := range w.peers {
		old, found, err := p.Answer(ctx, RepairQuery{QueueID: w.queueID, Producer: w.producerKey(), Sequence: 1,
			Challenge: [32]byte{9}, ReplicaSet: r.ReplicaSet, Certificate: r.CallerCert})
		if err != nil || !found {
			t.Fatalf("peer %s gave no answer to set up the replay: %v", p.name, err)
		}
		p.replay = &old
	}
	held, err := r.Holders(ctx, w.queueID, w.producerKey(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if held != 0 {
		t.Fatalf("%d peers counted with answers from an earlier challenge, want 0", held)
	}
}
