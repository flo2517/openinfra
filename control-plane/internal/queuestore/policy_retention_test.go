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
