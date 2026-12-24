package gateway

import (
	"context"
	"errors"
	"testing"
	"time"
)

// While the chain cannot be read, or its head stands still, the routes close after StaleHeadBound.
func TestRoutesCloseWhenTheChainStopsAdvancingForSixtySeconds(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	_, b := builderFor(t, src, &fakeProber{})
	ctx := context.Background()
	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	// The chain cannot be read for 59 s: still routed.
	src.err = errors.New("chain unreadable")
	testClock.t = testClock.t.Add(59 * time.Second)
	_ = b.Refresh(ctx)
	if got := routedLeases(b); len(got) != 1 {
		t.Fatalf("at 59 s without a head the route must stand, got %v", got)
	}
	// At 61 s it closes.
	testClock.t = testClock.t.Add(2 * time.Second)
	_ = b.Refresh(ctx)
	if got := routedLeases(b); len(got) != 0 {
		t.Fatalf("after 60 s without a new head the routes must close, got %v", got)
	}
}

func TestRoutesCloseWhenTheHeadStandsStillForSixtySeconds(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	_, b := builderFor(t, src, &fakeProber{})
	ctx := context.Background()
	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	// The chain reads fine, but the head never moves.
	testClock.t = testClock.t.Add(61 * time.Second)
	_ = b.Refresh(ctx)
	if got := routedLeases(b); len(got) != 0 {
		t.Fatalf("a head that stands still for 60 s must close the routes, got %v", got)
	}
	// A new head brings the route back with a new proof.
	src.view = viewWith(11, map[uint64]Target{1: target("127.0.0.1:9001", 2)})
	_ = b.Refresh(ctx)
	if got := routedLeases(b); len(got) != 1 {
		t.Fatalf("a new head and a proof must route again, got %v", got)
	}
}

// probeSpy records what the gateway routes at the moment each probe runs.
type probeSpy struct {
	g    *Gateway
	seen []string
}

func (p *probeSpy) Probe(_ context.Context, _ string, _ []byte, _ Challenge) error {
	ep, err := p.g.pick()
	if err != nil {
		p.seen = append(p.seen, "none")
	} else {
		p.seen = append(p.seen, ep)
	}
	return nil
}

// When a routed lease's record names another address, the old address stops carrying traffic before
// the new one is proved: during the probe nothing routes to the new address, and the old one is gone too.
func TestAChangedAddressStopsRoutingToTheOldOneBeforeItsProof(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	spy := &probeSpy{}
	g, b := builderFor(t, src, spy)
	spy.g = g
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ep, err := g.pick(); err != nil || ep != "127.0.0.1:9001" {
		t.Fatalf("setup: want the first address routed, got %q %v", ep, err)
	}
	spy.seen = nil
	src.view = viewWith(11, map[uint64]Target{1: target("127.0.0.1:9002", 2)})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(spy.seen) != 1 {
		t.Fatalf("want one probe, got %d", len(spy.seen))
	}
	if spy.seen[0] == "127.0.0.1:9002" || spy.seen[0] == "127.0.0.1:9001" {
		t.Fatalf("while the new address is unproved nothing may route to either address, routed to %q", spy.seen[0])
	}
}
