package gateway

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A view is measured by the chain's clock. Each case uses the test clock's now.
func viewAt(number uint64, chainTime time.Time) FinalizedView {
	v := viewWith(number, map[uint64]Target{1: target("127.0.0.1:9001", 2)})
	v.ChainTime = chainTime
	return v
}

func TestAFreshViewRoutes(t *testing.T) {
	pr := &fakeProber{}
	src := &fakeView{found: true, view: viewAt(10, testClock.t.Add(-10*time.Second))}
	_, b := builderFor(t, src, pr)
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := routedLeases(b); len(got) != 1 {
		t.Fatalf("a view 10 s old must route, got %v", got)
	}
}

// A node that lags while its head still moves: the view's chain time is 100 s old, so the routes close and
// nothing is probed, even though the head number advanced at this refresh.
func TestALaggingViewClosesWithoutAProbe(t *testing.T) {
	pr := &fakeProber{}
	src := &fakeView{found: true, view: viewAt(10, testClock.t.Add(-100*time.Second))}
	_, b := builderFor(t, src, pr)
	if err := b.Refresh(context.Background()); !errors.Is(err, ErrStaleView) {
		t.Fatalf("want ErrStaleView, got %v", err)
	}
	if got := routedLeases(b); len(got) != 0 {
		t.Fatalf("a lagging view must route nothing, got %v", got)
	}
	if len(pr.calls) != 0 {
		t.Fatalf("a lagging view must not be probed, got %d probes", len(pr.calls))
	}
}

// A restart beside a stuck node: the first view a fresh builder sees is already old, so nothing opens.
func TestARestartBesideAStuckNodeOpensNothing(t *testing.T) {
	pr := &fakeProber{}
	src := &fakeView{found: true, view: viewAt(10, testClock.t.Add(-5*time.Minute))}
	_, b := builderFor(t, src, pr)
	_ = b.Refresh(context.Background())
	if got := routedLeases(b); len(got) != 0 {
		t.Fatalf("a fresh builder on a stale view must open nothing, got %v", got)
	}
}

// The gateway's clock behind the chain's by more than the allowance refuses routes (fail closed).
func TestAClockBehindTheChainRefusesRoutes(t *testing.T) {
	pr := &fakeProber{}
	src := &fakeView{found: true, view: viewAt(10, testClock.t.Add(2*time.Minute))}
	_, b := builderFor(t, src, pr)
	if err := b.Refresh(context.Background()); !errors.Is(err, ErrStaleView) {
		t.Fatalf("a view dated after the gateway's clock must be refused, got %v", err)
	}
	if got := routedLeases(b); len(got) != 0 {
		t.Fatalf("routes must close when the gateway's clock is behind, got %v", got)
	}
}
