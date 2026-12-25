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

// QG211: the skip crosses every settled window in one call, and stops at the first window that needs asking.
func TestSkipSettledWindowsCrossesSettledWindowsAndStopsAtAHole(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	a := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{a} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 40, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	consumers := [][32]byte{a}
	for n := uint64(1); n <= 40; n++ {
		if n == 20 {
			continue // one hole: the window that holds 20 needs asking
		}
		if err := ackAt(t, s, queueID, producer(), a, n); err != nil {
			t.Fatal(err)
		}
	}
	cursor := uint64(1)
	crossed := s.SkipSettledWindows(queueID, producer(), consumers, &cursor, 40, 1, 16, 100)
	if crossed != 1 || cursor != 17 {
		t.Fatalf("the first window is settled and the second holds the hole: crossed %d, cursor %d; want 1 and 17", crossed, cursor)
	}
	if err := ackAt(t, s, queueID, producer(), a, 20); err != nil {
		t.Fatal(err)
	}
	cursor = 17
	crossed = s.SkipSettledWindows(queueID, producer(), consumers, &cursor, 40, 1, 16, 100)
	if crossed != 100 {
		t.Fatalf("with every entry settled, one round crosses up to its limit without asking: crossed %d, want 100", crossed)
	}
	if cursor < 1 || cursor > 40 {
		t.Fatalf("the cursor must stay within the chain after wrapping: %d", cursor)
	}
}

// Rule 4 entries count as settled for the window: a window whose held entries are all freed elsewhere needs no asking.
func TestWindowSettledCountsFreedElsewhereEntries(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	a := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{a} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 4, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	consumers := [][32]byte{a}
	if s.WindowSettled(queueID, producer(), consumers, 1, 4) {
		t.Fatal("nothing is settled or freed yet: the window must be asked")
	}
	for n := uint64(1); n <= 4; n++ {
		if _, err := s.MarkFreedElsewhere(queueID, producer(), n); err != nil {
			t.Fatal(err)
		}
	}
	if !s.WindowSettled(queueID, producer(), consumers, 1, 4) {
		t.Fatal("every held entry is freed elsewhere: the window needs no asking")
	}
}
