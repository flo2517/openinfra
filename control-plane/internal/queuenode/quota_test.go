package queuenode

import (
	"context"
	"errors"
	"testing"
)

// A node promises each queue its owner's size, and the total of its promises stays within its own total. A
// queue that does not fit is refused at admission (ErrNoRoom), before any entry is stored.
func TestReserveQueueKeepsWithinTheNodesTotal(t *testing.T) {
	st := newBehindStore(t)
	n := &Node{cfg: Config{MaxQueueBytes: 100, MaxTotalBytes: 150, Store: st}}
	q1, q2 := []byte("q-one"), []byte("q-two")
	if err := n.ReserveQueue(q1, 0); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("a queue that states no size was admitted: %v", err)
	}
	if err := n.ReserveQueue(q1, 200); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("a queue larger than the node's per-queue setting was admitted: %v", err)
	}
	if err := n.ReserveQueue(q1, 100); err != nil {
		t.Fatalf("first queue: %v", err)
	}
	if err := n.ReserveQueue(q2, 60); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("160 promised bytes were admitted against a total of 150: %v", err)
	}
	if err := n.ReserveQueue(q2, 50); err != nil {
		t.Fatalf("second queue at 50: %v", err)
	}
	if err := n.ReserveQueue(q2, 50); err != nil {
		t.Fatalf("the same size again must change nothing: %v", err)
	}
	// A lower size frees room, and a raised one needs it.
	if err := n.ReserveQueue(q1, 40); err != nil {
		t.Fatalf("lowering a queue's size must be allowed: %v", err)
	}
	if err := n.ReserveQueue(q2, 60); err != nil {
		t.Fatalf("raising into the room that lowering freed: %v", err)
	}
	if err := n.ReserveQueue(q2, 110); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("raising past the node's total was admitted: %v", err)
	}
	// A node with no settings serves nothing.
	none := &Node{cfg: Config{Store: st}}
	if err := none.ReserveQueue(q1, 10); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("a node with no size set admitted a queue: %v", err)
	}
}

// Repair on a full replica neither deletes what it holds nor loops: the append is refused as full, the chain
// waits for its backoff, and the entries already stored stay.
func TestRepairOnAFullReplicaDeletesNothingAndWaits(t *testing.T) {
	w, a, _ := autoFixture(t, 4)
	st := a.Store
	st.SetQueueLimit(w.queueID, 1<<30)
	a.Note(w.queueID, w.producerKey(), 3)
	a.Step(context.Background())
	if got := st.Tip(w.queueID, w.producerKey()); got != 3 {
		t.Fatalf("tip %d after the first repair, want 3", got)
	}
	before := st.QueueBytes(w.queueID)

	// The replica is now full, and the chain has one more entry to repair.
	st.SetQueueLimit(w.queueID, before)
	a.Note(w.queueID, w.producerKey(), 4)
	a.Step(context.Background())
	if got := st.Tip(w.queueID, w.producerKey()); got != 3 {
		t.Fatalf("tip moved to %d on a full replica, want 3", got)
	}
	if _, err := st.Get(w.queueID, w.producerKey(), 1); err != nil {
		t.Fatalf("a stored entry was lost on a full replica: %v", err)
	}
	if got := st.QueueBytes(w.queueID); got != before {
		t.Fatalf("stored bytes changed from %d to %d on a full replica", before, got)
	}
	// Right after a refused round, the next step does not retry at once (the backoff).
	a.Step(context.Background())
	if a.Pending() != 1 {
		t.Fatal("the chain was dropped: it must wait and try again later")
	}
}
