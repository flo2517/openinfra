package gateway

import (
	"context"
	"testing"
)

// A lease marked Own (an own-domain name's lease) is in the group, but the gateway's other names
// never get it: the pick skips it, and with only own leases left there is no route for them.
func TestAnOwnLeaseIsNeverPickedForTheOtherNames(t *testing.T) {
	own := target("127.0.0.1:9002", 3)
	own.Own = true
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2), 2: own})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	for i := 0; i < 20; i++ {
		lease, _, _, err := g.pickTarget()
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if lease != 1 {
			t.Fatalf("pick %d gave lease %d; an own lease must not be a target of the other names", i, lease)
		}
	}
}

func TestOnlyOwnLeasesGiveNoRouteForTheOtherNames(t *testing.T) {
	own := target("127.0.0.1:9002", 3)
	own.Own = true
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{2: own})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if _, _, _, err := g.pickTarget(); err == nil {
		t.Fatal("with only own leases, the other names must get no route")
	}
}
