package queuestore

import (
	"errors"
	"testing"
	"time"
)

// A small queue that fills up, is acked by its consumer, and is past retention takes new entries again. Before
// segments were sized from the queue, its only segment was never freed, so it stayed full for ever.
func TestASmallQueueFillsAckedAndSweptAcceptsAgain(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.Retention = 24 * time.Hour
	con := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	s.SetQueueLimit(queueID, 128<<10)
	es, cts, sigs := seq(t, 1, 1500, [32]byte{})
	filled := -1
	for i := range es {
		if err := s.Append(es[i], sigs[i], cts[i]); err != nil {
			if !errors.Is(err, ErrResourceExhausted) {
				t.Fatalf("append %d: %v", i, err)
			}
			filled = i
			break
		}
	}
	if filled < 0 {
		t.Fatal("setup: the queue never filled")
	}
	for i := 0; i < filled; i++ {
		st, err := s.Receive(queueID, producer(), con, 10, 3)
		if err != nil {
			t.Fatal(err)
		}
		if err := ackAt(t, s, queueID, producer(), con, st.Entry.Sequence); err != nil {
			t.Fatal(err)
		}
	}
	c.t = c.t.Add(48 * time.Hour)
	if removed, _ := s.Sweep(); removed == 0 {
		t.Fatal("acked and past retention: the queue's old segments must be freed")
	}
	if err := s.Append(es[filled], sigs[filled], cts[filled]); err != nil {
		t.Fatalf("after the sweep the refused entry must be accepted: %v", err)
	}
}
