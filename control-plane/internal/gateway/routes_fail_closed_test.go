package gateway

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/openinfra/network/internal/replicaroute"
)

// A failed read of the interface addresses ends the group's routes at once: the
// route builder fails closed, as the comment on Refresh says (review of #640).
func TestAnOwnAddressFailureEndsTheRoutes(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := g.pick(); err != nil {
		t.Fatalf("setup: no route after a good refresh: %v", err)
	}
	orig := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("no netlink") }
	t.Cleanup(func() { interfaceAddrs = orig })
	if err := b.Refresh(context.Background()); !errors.Is(err, ErrNoOwnAddresses) {
		t.Fatalf("want ErrNoOwnAddresses, got %v", err)
	}
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("routes survived an unknown own-address set: %v", err)
	}
}
