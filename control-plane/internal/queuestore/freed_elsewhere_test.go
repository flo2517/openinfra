package queuestore

import (
	"testing"
	"time"
)

// Amendment 5, rule 4: an entry three providers say is gone frees its segment once this replica's retention
// has passed, with no consumer ack. Before retention, nothing is freed.
func TestFreedElsewhereFreesOnlyPastRetention(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{{21}} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	for n := uint64(1); n <= 10; n++ {
		if _, err := s.MarkFreedElsewhere(queueID, producer(), n); err != nil {
			t.Fatal(err)
		}
	}
	if removed, _ := s.Sweep(); removed != 0 {
		t.Fatalf("before retention: removed %d, want 0", removed)
	}
	c.t = c.t.Add(48 * time.Hour)
	if removed, _ := s.Sweep(); removed == 0 {
		t.Fatal("freed elsewhere and retention passed: the oldest segment must be freed")
	}
}

// One entry of a segment not marked keeps the whole segment: the mark frees nothing it does not name.
func TestFreedElsewhereNeedsEveryEntryOfTheSegment(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{{21}} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	for n := uint64(2); n <= 10; n++ {
		if _, err := s.MarkFreedElsewhere(queueID, producer(), n); err != nil {
			t.Fatal(err)
		}
	}
	c.t = c.t.Add(48 * time.Hour)
	if removed, _ := s.Sweep(); removed != 0 {
		t.Fatalf("entry 1 is not marked: removed %d, want 0", removed)
	}
	if s.IsFreedElsewhere(queueID, producer(), 1) {
		t.Fatal("entry 1 was never marked")
	}
}

// A mark names only an entry this replica holds.
func TestFreedElsewhereRefusesAnEntryNotHeld(t *testing.T) {
	s, _ := Open(cfg(t.TempDir(), &clock{time.Unix(1_000_000, 0)}))
	defer s.Close()
	if _, err := s.MarkFreedElsewhere(queueID, producer(), 1); err == nil {
		t.Fatal("a mark for an entry this replica does not hold must be refused")
	}
}
