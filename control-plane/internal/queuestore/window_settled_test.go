package queuestore

import (
	"testing"
	"time"
)

// QG211: a window is settled here when every held entry in it is acked or dead for every consumer. Until then it
// is asked again.
func TestWindowSettledNeedsEveryConsumerOnEveryHeldEntry(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	a, b := [32]byte{21}, [32]byte{22}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{a, b} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	consumers := [][32]byte{a, b}
	if s.WindowSettled(queueID, producer(), consumers, 1, 4) {
		t.Fatal("nothing is settled yet: the window must be asked")
	}
	ackAll(t, s, a)
	if s.WindowSettled(queueID, producer(), consumers, 1, 4) {
		t.Fatal("one consumer acked: the window must still be asked")
	}
	ackAll(t, s, b)
	if !s.WindowSettled(queueID, producer(), consumers, 1, 4) {
		t.Fatal("both consumers acked every held entry: the window is settled and must not be asked again")
	}
	if !s.WindowSettled(queueID, producer(), consumers, 100, 4) {
		t.Fatal("entries not held here need no asking")
	}
}
