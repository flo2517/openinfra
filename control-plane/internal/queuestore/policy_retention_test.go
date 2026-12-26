package queuestore

import (
	"testing"
	"time"
)

// Two replicas' worth of one queue: a policy that states a day of retention frees its acked segments
// after a day, not after the store's default of 14 days.
func TestPolicyRetentionFreesAcknowledgedSegmentsAfterItsDays(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	con := [32]byte{21}
	cf := cfg(dir, c)
	cf.StateDir = state
	cf.MaxSegmentBytes = 200
	cf.BlockHeight = func() uint64 { return 100 }
	cf.Policy = func([]byte) ([][32]byte, [][32]byte) {
		return [][32]byte{con}, [][32]byte{producer()}
	}
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)
	s.SetQueueRetentionDays(queueID, 1)
	c.t = c.t.Add(48 * time.Hour)
	for i := 0; i < 5; i++ {
		if _, err := s.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	if s.FreedSegments() == 0 {
		t.Fatal("a policy of one day must free acknowledged segments after two days")
	}
}

// Without a policy's days, the store keeps its default: the same acknowledged queue is not freed after two days.
func TestWithoutAPolicyTheDefaultRetentionKeepsTheSegments(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	con := [32]byte{21}
	cf := cfg(dir, c)
	cf.StateDir = state
	cf.MaxSegmentBytes = 200
	cf.BlockHeight = func() uint64 { return 100 }
	cf.Policy = func([]byte) ([][32]byte, [][32]byte) {
		return [][32]byte{con}, [][32]byte{producer()}
	}
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)
	c.t = c.t.Add(48 * time.Hour)
	for i := 0; i < 5; i++ {
		if _, err := s.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	if s.FreedSegments() != 0 {
		t.Fatalf("the default of 14 days must keep the segments after two days, freed %d", s.FreedSegments())
	}
}

// retentionStore is a queue of ten entries in small segments, with the given readers and policy days. The first
// reader acknowledged everything.
func retentionStore(t *testing.T, days uint32, readers ...[32]byte) (*Store, *clock) {
	t.Helper()
	c := &clock{time.Unix(1_000_000, 0)}
	cf := cfg(t.TempDir(), c)
	cf.StateDir = t.TempDir()
	cf.MaxSegmentBytes = 200
	cf.BlockHeight = func() uint64 { return 100 }
	cf.Policy = func([]byte) ([][32]byte, [][32]byte) { return readers, [][32]byte{producer()} }
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, readers[0])
	s.SetQueueRetentionDays(queueID, days)
	return s, c
}

func sweepFreed(t *testing.T, s *Store) int64 {
	t.Helper()
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	return s.FreedSegments()
}

// A short retention never frees an entry that one reader has not acknowledged, however old it is.
func TestAShortRetentionKeepsWhatOneReaderHasNotAcknowledged(t *testing.T) {
	late := [32]byte{22}
	s, c := retentionStore(t, 1, [32]byte{21}, late)
	c.t = c.t.Add(365 * 24 * time.Hour)
	if n := sweepFreed(t, s); n != 0 {
		t.Fatalf("freed %d segments that a reader has not acknowledged", n)
	}
	ackAll(t, s, late)
	if n := sweepFreed(t, s); n == 0 {
		t.Fatal("nothing was freed once every reader acknowledged")
	}
}

// ADR-060 Q3: 14 days is the maximum, so a policy that states more keeps 14.
func TestAPolicyAboveTheMaximumKeepsFourteenDays(t *testing.T) {
	s, c := retentionStore(t, 36500, [32]byte{21})
	c.t = c.t.Add(13 * 24 * time.Hour)
	if n := sweepFreed(t, s); n != 0 {
		t.Fatalf("freed %d segments before 14 days", n)
	}
	c.t = c.t.Add(48 * time.Hour)
	if n := sweepFreed(t, s); n == 0 {
		t.Fatal("nothing was freed after 14 days")
	}
}
