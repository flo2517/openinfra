package tenantobjects

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"testing"
	"time"
)

// lose empties a node and returns a func that gives it back what it held.
func lose(node *fakeNode) func() {
	var held map[Hash][]byte
	node.set(func() { held, node.blobs = maps.Clone(node.blobs), map[Hash][]byte{} })
	return func() { node.set(func() { node.blobs = maps.Clone(held) }) }
}

func holds(node *fakeNode) int {
	node.mu.Lock()
	defer node.mu.Unlock()
	return len(node.blobs)
}

func sweep(t *testing.T, w *Sweeper, checked int) []SweepResult {
	t.Helper()
	report, err := w.Pass(context.Background())
	if err != nil || report.Checked != checked {
		t.Fatalf("checked %d, %v", report.Checked, err)
	}
	return report.Short
}

func TestASweepWaitsForASilentNodeAndCopiesAfterTheGrace(t *testing.T) {
	f := newFixture(t, 4)
	ctx := context.Background()
	for _, name := range []string{"a", "b"} {
		if _, err := f.store.Put(ctx, name, bytes.NewReader(pattern(3000)), f.addresses()[:3], false); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(1000, 0)
	w := &Sweeper{Store: f.store, Nodes: f.addresses(), Grace: time.Hour, now: func() time.Time { return now }}
	if short := sweep(t, w, 2); len(short) != 0 {
		t.Fatalf("a whole index: %+v", short)
	}

	silent := func(down bool) { f.nodes[0].set(func() { f.nodes[0].silent = down }) }
	silent(true)
	short := sweep(t, w, 2)
	if len(short) != 2 || short[0].Action != SweepWaiting || short[0].Answering != 2 || short[0].Remaining != time.Hour {
		t.Fatalf("a silent node: %+v", short)
	}
	// It comes back within the grace: nothing was copied, and its next silence
	// gets the whole grace again.
	silent(false)
	if short = sweep(t, w, 2); len(short) != 0 || holds(f.nodes[3]) != 0 {
		t.Fatalf("the node is back: %+v", short)
	}
	silent(true)
	now = now.Add(30 * time.Minute)
	if short = sweep(t, w, 2); len(short) != 2 || short[0].Remaining != time.Hour {
		t.Fatalf("a second silence: %+v", short)
	}
	// The node is gone for good, so the fourth takes its copies.
	lose(f.nodes[0])
	f.nodes[0].set(func() { f.nodes[0].refusePuts = true })
	now = now.Add(time.Hour)
	short = sweep(t, w, 2)
	if len(short) != 2 || short[0].Action != SweepRepaired || short[1].Action != SweepRepaired || holds(f.nodes[3]) != 2 {
		t.Fatalf("after the grace: %+v", short)
	}
	// The dead holder stays listed, and three others answer: nothing to do.
	if short = sweep(t, w, 2); len(short) != 0 {
		t.Fatalf("after the repair: %+v", short)
	}
}

func TestASweepDoesNotWaitForACopyThatIsGoneAndPacesAFailedRepair(t *testing.T) {
	f := newFixture(t, 3)
	if _, err := f.store.Put(context.Background(), "a", bytes.NewReader(pattern(3000)), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w := &Sweeper{Store: f.store, Nodes: f.addresses(), Grace: time.Hour, now: func() time.Time { return now }}
	lose(f.nodes[0])
	if short := sweep(t, w, 1); len(short) != 1 || short[0].Action != SweepRepaired || holds(f.nodes[0]) != 1 {
		t.Fatalf("a copy the node says it lost: %+v", short)
	}

	// Refused and with no fourth node, the repair fails, and is not tried again
	// before the grace ends.
	lose(f.nodes[0])
	f.nodes[0].set(func() { f.nodes[0].refusePuts = true })
	if short := sweep(t, w, 1); len(short) != 1 || short[0].Action != SweepFailed {
		t.Fatalf("nowhere to copy: %+v", short)
	}
	f.nodes[0].set(func() { f.nodes[0].refusePuts = false })
	now = now.Add(time.Minute)
	short := sweep(t, w, 1)
	if len(short) != 1 || short[0].Action != SweepWaiting || short[0].Remaining != 59*time.Minute {
		t.Fatalf("just after a failure: %+v", short)
	}
	now = now.Add(time.Hour)
	if short = sweep(t, w, 1); len(short) != 1 || short[0].Action != SweepRepaired {
		t.Fatalf("after the grace: %+v", short)
	}
}

func TestASweepRepairsBelowTheQuorumAtOnceAndSaysWhenItCannot(t *testing.T) {
	f := newFixture(t, 3)
	if _, err := f.store.Put(context.Background(), "a", bytes.NewReader(pattern(3000)), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	w := &Sweeper{Store: f.store, Nodes: f.addresses(), Grace: time.Hour}
	lose(f.nodes[0])
	lose(f.nodes[1])
	short := sweep(t, w, 1)
	if len(short) != 1 || short[0].Action != SweepRepaired || short[0].Answering != 1 ||
		holds(f.nodes[0]) != 1 || holds(f.nodes[1]) != 1 {
		t.Fatalf("one copy left: %+v", short)
	}

	// Every copy gone: no repair, and the pass says so.
	for _, node := range f.nodes {
		lose(node)
	}
	short = sweep(t, w, 1)
	if len(short) != 1 || short[0].Action != SweepFailed || !errors.Is(short[0].Err, ErrUnavailable) {
		t.Fatalf("no copy left: %+v", short)
	}
}
