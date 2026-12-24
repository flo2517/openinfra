package tenantobjects

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"testing"
	"time"
)

// holderNodes are the nodes an entry lists, in its order.
func holderNodes(t *testing.T, f *fixture, name string) []*fakeNode {
	t.Helper()
	e, _, err := f.store.entry(name)
	if err != nil {
		t.Fatal(err)
	}
	var out []*fakeNode
	for _, holder := range e.Holders {
		for _, node := range f.nodes {
			if node.address.String() == holder {
				out = append(out, node)
			}
		}
	}
	return out
}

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

func TestARepairReadsWithoutTheIndexLockAndLeavesWhatWasRemovedForPrune(t *testing.T) {
	f := newFixture(t, 4)
	ctx := context.Background()
	if _, err := f.store.Put(ctx, "a", bytes.NewReader(pattern(3000)), f.addresses()[:3], false); err != nil {
		t.Fatal(err)
	}
	holders := holderNodes(t, f, "a")
	gone := holders[2]
	lose(gone)
	gone.set(func() { gone.refusePuts = true })
	var during error
	// As the second copy is asked for, the first being read already.
	holders[1].set(func() {
		holders[1].onGet = func() {
			// Both need the lock.
			if _, err := f.store.Put(ctx, "b", bytes.NewReader(pattern(10)), f.addresses()[1:], false); err != nil {
				during = err
				return
			}
			_, during = f.store.Remove(ctx, "a")
		}
	})
	result, err := f.store.Repair(ctx, "a", f.addresses())
	if during != nil || !errors.Is(err, ErrNoSuchObject) || len(result.Written) == 0 || result.After != nil {
		t.Fatalf("during %v: %v, %+v", during, err, result)
	}
	if _, err := f.store.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	// Only "b" is left anywhere.
	for i, node := range f.nodes {
		if held := holds(node); held > 1 || (node == gone && held != 0) {
			t.Fatalf("node %d holds %d blobs", i, held)
		}
	}
}

func TestANodeThatLosesWhatItWasSentIsLeftAside(t *testing.T) {
	f := newFixture(t, 4)
	if _, err := f.store.Put(context.Background(), "a", bytes.NewReader(pattern(3000)), f.addresses()[:3], false); err != nil {
		t.Fatal(err)
	}
	w := &Sweeper{Store: f.store, Nodes: f.addresses(), Grace: time.Hour}
	for pass := range AsideAfter {
		lose(f.nodes[0])
		if short := sweep(t, w, 1); len(short) != 1 || short[0].Action != SweepRepaired || holds(f.nodes[0]) != 1 {
			t.Fatalf("pass %d: %+v", pass, short)
		}
	}
	lose(f.nodes[0])
	report, err := w.Pass(context.Background())
	if err != nil || len(report.Aside) != 1 || report.Aside[0] != f.nodes[0].address.Account {
		t.Fatalf("got %+v, %v", report, err)
	}
	if len(report.Short) != 1 || report.Short[0].Action != SweepRepaired || holds(f.nodes[0]) != 0 || holds(f.nodes[3]) != 1 {
		t.Fatalf("the copy went elsewhere: %+v", report.Short)
	}
}

func TestARepublicationPublishesRepairsAloneAndNotTooOften(t *testing.T) {
	f := newFixture(t, 4)
	ctx := context.Background()
	chain := newFakeChain()
	f.put(t, f.store, "a", "alpha", false)
	f.publish(t, f.store, chain)
	now := time.Unix(100_000, 0)
	w := &Sweeper{Store: f.store, Nodes: f.addresses()}
	r := &Republication{Store: f.store, Chain: chain, Name: "photos", Nodes: f.addresses(),
		Spacing: time.Hour, now: func() time.Time { return now }}
	// pass loses what a holder of "a" has, sweeps, and runs meanwhile before
	// the publication.
	pass := func(losing bool, meanwhile func()) (*PublishResult, time.Duration, error) {
		t.Helper()
		if losing {
			lose(holderNodes(t, f, "a")[0])
		}
		if err := r.Begin(); err != nil {
			t.Fatal(err)
		}
		report, err := w.Pass(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if meanwhile != nil {
			meanwhile()
		}
		return r.End(ctx, report)
	}

	if result, _, err := pass(true, nil); err != nil || result == nil || result.Sequence != 2 {
		t.Fatalf("after a repair: %+v, %v", result, err)
	}
	now = now.Add(20 * time.Minute)
	if result, wait, err := pass(true, nil); err != nil || result != nil || wait != 40*time.Minute || !r.Owed() {
		t.Fatalf("too soon: %+v, %v, %v", result, wait, err)
	}
	now = now.Add(40 * time.Minute)
	if result, _, err := pass(false, nil); err != nil || result == nil || result.Sequence != 3 || r.Owed() {
		t.Fatalf("what was owed: %+v, %v", result, err)
	}

	// A change the tenant makes between the repair and the publication is
	// theirs to publish, and so is one made before the pass.
	now = now.Add(2 * time.Hour)
	result, _, err := pass(true, func() { f.put(t, f.store, "b", "beta", false) })
	if result != nil || !errors.Is(err, ErrUnpublishedChanges) || r.Owed() {
		t.Fatalf("changed during the pass: %+v, %v", result, err)
	}
	result, _, err = pass(true, nil)
	if result != nil || !errors.Is(err, ErrUnpublishedChanges) {
		t.Fatalf("changed before the pass: %+v, %v", result, err)
	}
	if status, err := f.store.Status(); err != nil || status.Sequence != 3 || !status.Unpublished {
		t.Fatalf("got %+v, %v", status, err)
	}
}

func TestASweepDoesNotKeepReadingForANodeThatLiesAboutItsCopy(t *testing.T) {
	f := newFixture(t, 4)
	if _, err := f.store.Put(context.Background(), "a", bytes.NewReader(pattern(3000)), f.addresses()[:3], false); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w := &Sweeper{Store: f.store, Nodes: f.addresses(), Grace: time.Hour, now: func() time.Time { return now }}
	f.nodes[0].set(func() { f.nodes[0].denies = true })
	liar := f.nodes[0].address.String()

	for pass := 1; pass <= AsideAfter; pass++ {
		report, err := w.Pass(context.Background())
		if err != nil || len(report.Short) != 1 {
			t.Fatalf("pass %d: %+v, %v", pass, report.Short, err)
		}
		result := report.Short[0]
		if result.Action != SweepIntact || len(result.Doubted) != 1 || result.Doubted[0] != liar ||
			!bytes.Equal(result.IndexBefore, result.IndexAfter) || holds(f.nodes[3]) != 0 {
			t.Fatalf("pass %d: %+v", pass, result)
		}
		if aside := len(report.Aside); (pass == AsideAfter) != (aside == 1) {
			t.Fatalf("pass %d: %d set aside", pass, aside)
		}
		// Within the grace nothing is read again.
		if pass < AsideAfter {
			if short := sweep(t, w, 1); len(short) != 1 || short[0].Action != SweepWaiting {
				t.Fatalf("within the grace of pass %d: %+v", pass, short)
			}
		}
		now = now.Add(time.Hour)
	}
	// Its copy no longer counts: the fourth node takes one, and that ends it.
	short := sweep(t, w, 1)
	if len(short) != 1 || short[0].Action != SweepRepaired || holds(f.nodes[3]) != 1 {
		t.Fatalf("a liar set aside: %+v", short)
	}
	if short = sweep(t, w, 1); len(short) != 0 {
		t.Fatalf("after the copy elsewhere: %+v", short)
	}
}

func TestALieDoesNotDelayTheRepairOfAnotherNodesLoss(t *testing.T) {
	f := newFixture(t, 3)
	if _, err := f.store.Put(context.Background(), "a", bytes.NewReader(pattern(3000)), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	w := &Sweeper{Store: f.store, Nodes: f.addresses(), Grace: time.Hour, now: func() time.Time { return now }}
	f.nodes[0].set(func() { f.nodes[0].denies = true })
	if short := sweep(t, w, 1); len(short) != 1 || short[0].Action != SweepIntact {
		t.Fatalf("a lie: %+v", short)
	}
	// Within that grace the liar answers well and another node loses its copy.
	f.nodes[0].set(func() { f.nodes[0].denies = false })
	lose(f.nodes[1])
	now = now.Add(time.Minute)
	if short := sweep(t, w, 1); len(short) != 1 || short[0].Action != SweepRepaired || holds(f.nodes[1]) != 1 {
		t.Fatalf("a real loss after a lie: %+v", short)
	}
}
