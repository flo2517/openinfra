package replicaroute

import (
	"errors"
	"testing"
	"time"
)

// fakeClock is the injected clock: tests move time by hand.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func newTable(t *testing.T, quorum int, clock *fakeClock) *Table {
	t.Helper()
	table, err := New(Config{Quorum: quorum, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func obs(lease uint64, observer string, seq uint64, healthy bool, deadline time.Time) Observation {
	return Observation{Lease: lease, Observer: observer, Sequence: seq, Healthy: healthy, Deadline: deadline}
}

func TestNewRefusesAZeroQuorumAndAMissingClock(t *testing.T) {
	if _, err := New(Config{Quorum: 0, Now: time.Now}); err == nil {
		t.Error("a zero quorum must be refused")
	}
	if _, err := New(Config{Quorum: 1}); err == nil {
		t.Error("a missing clock must be refused")
	}
}

func TestRoutesOnlyToReplicasWithAQuorumOfHealthyObservers(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	table := newTable(t, 2, clock)
	deadline := clock.now.Add(time.Minute)
	table.Record(obs(1, "a", 1, true, deadline))
	table.Record(obs(1, "b", 1, true, deadline))
	table.Record(obs(2, "a", 1, true, deadline)) // one observer only
	table.Record(obs(3, "a", 1, false, deadline))
	table.Record(obs(3, "b", 1, true, deadline))

	live, err := table.Route([]uint64{3, 2, 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0] != 1 {
		t.Fatalf("routed to %v, want only replica 1", live)
	}
}

func TestAnExpiredObservationStopsCountingAsTheClockMoves(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	table := newTable(t, 1, clock)
	table.Record(obs(1, "a", 1, true, clock.now.Add(10*time.Second)))
	if !table.Routable(1) {
		t.Fatal("a fresh healthy observation must route")
	}
	clock.now = clock.now.Add(11 * time.Second)
	if table.Routable(1) {
		t.Fatal("an observation past its deadline must stop routing")
	}
}

func TestAStaleOrRepeatedSequenceIsIgnored(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	table := newTable(t, 1, clock)
	deadline := clock.now.Add(time.Minute)
	if !table.Record(obs(1, "a", 5, true, deadline)) {
		t.Fatal("first observation must be kept")
	}
	if table.Record(obs(1, "a", 5, false, deadline)) {
		t.Error("a repeated sequence must be refused")
	}
	if table.Record(obs(1, "a", 4, false, deadline)) {
		t.Error("an older sequence must be refused")
	}
	if !table.Routable(1) {
		t.Error("the refused observations must not have changed the table")
	}
}

func TestAnAlreadyExpiredObservationIsRefused(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	table := newTable(t, 1, clock)
	if table.Record(obs(1, "a", 1, true, clock.now)) {
		t.Error("an observation whose deadline is not in the future must be refused")
	}
}

func TestAGroupWithNoRoutableReplicaIsAnExplicitError(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	table := newTable(t, 1, clock)
	_, err := table.Route([]uint64{7, 8})
	if !errors.Is(err, ErrNoRoutableReplica) {
		t.Fatalf("err = %v, want ErrNoRoutableReplica", err)
	}
}

func TestTheRouteTableIsDeterministicAcrossInputOrder(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	first := newTable(t, 1, clock)
	second := newTable(t, 1, clock)
	deadline := clock.now.Add(time.Minute)
	for _, lease := range []uint64{5, 2, 9} {
		first.Record(obs(lease, "a", 1, true, deadline))
	}
	for _, lease := range []uint64{9, 5, 2} {
		second.Record(obs(lease, "a", 1, true, deadline))
	}
	a, err := first.Route([]uint64{9, 5, 2})
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.Route([]uint64{2, 9, 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("tables differ: %v vs %v", a, b)
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("tables differ at %d: %v vs %v", i, a, b)
		}
	}
}
