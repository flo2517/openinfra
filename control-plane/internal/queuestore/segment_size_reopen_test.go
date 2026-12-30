package queuestore

import (
	"testing"
	"time"
)

// A queue already on disk keeps its readability when the segment size changes: the sizes apply only where a new
// segment starts, and the entries written under the older size are read as they are.
func TestEntriesWrittenUnderAnOlderSegmentSizeStayReadable(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	c := &clock{time.Unix(1_000_000, 0)}
	block := uint64(100)
	mk := func(segment int64, limit int64) *Store {
		cf := cfg(dir, c)
		cf.StateDir = state
		cf.MaxSegmentBytes = segment
		cf.BlockHeight = func() uint64 { return block }
		cf.Policy = func([]byte) ([][32]byte, [][32]byte) { return [][32]byte{consumer}, [][32]byte{producer()} }
		s, err := Open(cf)
		if err != nil {
			t.Fatal(err)
		}
		s.SetQueueProducers(queueID, 1)
		if limit > 0 {
			s.SetQueueLimit(queueID, limit)
		}
		return s
	}
	s := mk(1<<20, 0)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 5, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()

	// Reopened with a much smaller segment size and a queue limit: the five entries are still there, in order.
	s = mk(64<<10, 3*(272<<10))
	defer s.Close()
	for i := uint64(1); i <= 5; i++ {
		got, err := s.Get(queueID, producer(), i)
		if err != nil {
			t.Fatalf("sequence %d is unreadable after the size change: %v", i, err)
		}
		if got.Entry.Sequence != i {
			t.Fatalf("sequence %d came back as %d", i, got.Entry.Sequence)
		}
	}
}
