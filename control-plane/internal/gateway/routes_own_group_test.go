package gateway

import (
	"context"
	"errors"
	"testing"
)

// fakeOwn is an own-domain lease source with fixed answers.
type fakeOwn struct {
	targets map[uint64]Target
	err     error
	asked   map[uint64][32]byte
}

func (f *fakeOwn) OwnTargets(_ context.Context, want map[uint64][32]byte) (map[uint64]Target, error) {
	f.asked = want
	return f.targets, f.err
}

// Without a group, a gateway with own leases still routes them, marked Own.
func TestOwnLeasesAreRoutedWhenThereIsNoGroup(t *testing.T) {
	own := target("127.0.0.1:9003", 4)
	src := &fakeView{found: false}
	g, b := builderFor(t, src, &fakeProber{})
	b.WithOwnLeases(&fakeOwn{targets: map[uint64]Target{3: own}}, func() map[uint64][32]byte {
		return map[uint64][32]byte{3: {9}}
	})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh with no group but own leases: %v", err)
	}
	if !b.OwnLive(3) {
		t.Fatal("the own lease proved its name and must be live")
	}
	if _, _, _, err := g.pickTarget(); err == nil {
		t.Fatal("the own lease must not be a target of the other names")
	}
}

// Without own leases, a missing group still ends the routes with the old answer.
func TestNoGroupWithoutOwnLeasesStillEndsTheRoutes(t *testing.T) {
	src := &fakeView{found: false}
	_, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); !errors.Is(err, ErrNoFinalizedView) {
		t.Fatalf("no group and no own leases: %v, want ErrNoFinalizedView", err)
	}
}

// A failed own read leaves the own leases out and does not stop the group.
func TestAFailedOwnReadDoesNotStopTheGroup(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	b.WithOwnLeases(&fakeOwn{err: errors.New("chain unreadable")}, func() map[uint64][32]byte { return map[uint64][32]byte{3: {9}} })
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if lease, _, _, err := g.pickTarget(); err != nil || lease != 1 {
		t.Fatalf("the group must still route lease 1: lease %d, err %v", lease, err)
	}
	if b.OwnLive(3) {
		t.Fatal("an own lease that was not read must not be live")
	}
}

// After a restart nothing is live until the first good refresh: the table serves no own name.
func TestAfterARestartNoOwnLeaseIsLiveBeforeTheFirstRefresh(t *testing.T) {
	src := &fakeView{found: false}
	_, b := builderFor(t, src, &fakeProber{})
	b.WithOwnLeases(&fakeOwn{targets: map[uint64]Target{3: target("127.0.0.1:9003", 4)}}, func() map[uint64][32]byte {
		return map[uint64][32]byte{3: {9}}
	})
	if b.OwnLive(3) {
		t.Fatal("a fresh builder must not report an own lease live before a refresh")
	}
}
