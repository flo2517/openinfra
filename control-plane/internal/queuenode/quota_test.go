package queuenode

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/queuestore"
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

// A queue that does not fit, and holds nothing here, is refused at start, and the queues that fit are served.
func TestAQueueThatDoesNotFitIsRefusedAndTheOthersServe(t *testing.T) {
	st := newBehindStore(t)
	n := &Node{cfg: Config{MaxQueueBytes: 100, MaxTotalBytes: 150, Store: st}}
	q1, q2 := []byte("fits"), []byte("does-not-fit")
	if closed, err := n.ReserveQueueAt(q1, 100); err != nil || closed {
		t.Fatalf("the queue that fits: closed=%v err=%v", closed, err)
	}
	closed, err := n.ReserveQueueAt(q2, 60)
	if !errors.Is(err, ErrNoRoom) || closed {
		t.Fatalf("a queue that does not fit and holds nothing must be refused, not closed: closed=%v err=%v", closed, err)
	}
	if _, err := n.ReserveQueueAt(q1, 100); err != nil {
		t.Fatalf("the queue that fits must keep being served: %v", err)
	}
}

// A queue this node already holds entries for stays open for reads and acks when its settings are lowered:
// new entries are refused by the store, and the stored ones are still there.
func TestAHeldQueueStaysOpenForReadsWhenItsSettingsAreLowered(t *testing.T) {
	w := newRepairWorld(t, 4)
	st := newBehindStore(t)
	r := w.behind(t, st)
	ctx := context.Background()
	if _, err := r.Repair(ctx, w.queueID, w.producerKey(), 1, 3); err != nil {
		t.Fatalf("set up three stored entries: %v", err)
	}
	n := &Node{cfg: Config{MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30, Store: st}}
	if _, err := n.ReserveQueueAt(w.queueID, 1<<30); err != nil {
		t.Fatalf("admit at the owner's size: %v", err)
	}
	held := st.QueueBytes(w.queueID)
	if held == 0 {
		t.Fatal("no bytes held after the repair")
	}
	n.cfg.MaxQueueBytes = 1 // the operator lowers the node's own setting below what the queue holds
	closed, err := n.ReserveQueueAt(w.queueID, 1<<30)
	if err != nil || !closed {
		t.Fatalf("a held queue over the settings must be closed, not refused: closed=%v err=%v", closed, err)
	}
	if got := st.QueueBytes(w.queueID); got != held {
		t.Fatalf("stored bytes changed from %d to %d when the queue closed", held, got)
	}
	if _, err := st.Get(w.queueID, w.producerKey(), 1); err != nil {
		t.Fatalf("a stored entry is unreadable on a closed queue: %v", err)
	}
	// The next entry is refused by the store, with the reason, and nothing is written.
	_, err = r.Repair(ctx, w.queueID, w.producerKey(), 4, 4)
	if !errors.Is(err, queuestore.ErrResourceExhausted) {
		t.Fatalf("a new entry on a closed queue was not refused as full: %v", err)
	}
	if got := st.Tip(w.queueID, w.producerKey()); got != 3 {
		t.Fatalf("tip %d on a closed queue, want 3", got)
	}
}
