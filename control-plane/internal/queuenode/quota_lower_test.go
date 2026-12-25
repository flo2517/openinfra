package queuenode

import (
	"errors"
	"testing"
)

// TestLoweringAFullQueueFreesNoRoom: a queue holding its bytes is lowered far below them. Its bytes are still on
// disk, so the node keeps the room for them, and a second queue of the same size is refused.
func TestLoweringAFullQueueFreesNoRoom(t *testing.T) {
	w := newRepairWorld(t, 3)
	st := newBehindStore(t)
	for _, b := range w.chain {
		if err := st.Append(b.Entry, b.Signature, b.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	held := st.QueueBytes(w.queueID)
	if held <= 0 {
		t.Fatal("setup: the queue holds no bytes")
	}
	n := &Node{cfg: Config{MaxQueueBytes: 1 << 30, MaxTotalBytes: held + 100, Store: st}}
	if _, err := n.ReserveQueueAt(w.queueID, uint64(held)); err != nil {
		t.Fatalf("reserve at its size: %v", err)
	}
	if _, err := n.ReserveQueueAt(w.queueID, 1); err != nil {
		t.Fatalf("lower to 1 byte: %v", err)
	}
	other := []byte("second-queue")
	if _, err := n.ReserveQueueAt(other, uint64(held)); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("second queue of %d bytes: err = %v, want ErrNoRoom: the lowered queue still holds %d bytes", held, err, held)
	}
}
