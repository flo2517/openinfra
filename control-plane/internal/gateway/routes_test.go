package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

type fakeView struct {
	view  FinalizedView
	found bool
	err   error
}

func (f *fakeView) FinalizedView(context.Context, [32]byte) (FinalizedView, bool, error) {
	return f.view, f.found, f.err
}

type fakeProber struct {
	fail  map[string]bool
	calls []Challenge
}

func (f *fakeProber) Probe(_ context.Context, endpoint string, _ []byte, c Challenge) error {
	f.calls = append(f.calls, c)
	if f.fail[endpoint] {
		return ErrProofRefused
	}
	return nil
}

func builderFor(t *testing.T, src RouteSource, pr EndpointProber) (*Gateway, *RouteBuilder) {
	t.Helper()
	g, err := New(Config{
		ListenAddr: "127.0.0.1:0", Group: []uint64{99}, Endpoints: map[uint64]string{99: "127.0.0.1:1"},
		AllowLoopbackEndpoints: true, Quorum: 1, Now: time.Now, AllowedObservers: []string{SelfObserver},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRouteBuilder(g, src, pr, [32]byte{7}, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return g, b
}

func viewWith(number uint64, targets map[uint64]Target) FinalizedView {
	return FinalizedView{Number: number, Hash: [32]byte{8}, Targets: targets}
}

func target(ep string, acct byte) Target {
	return Target{Endpoint: ep, Account: [32]byte{acct}, Genesis: [32]byte{1}, Key: []byte("key")}
}

func TestProvenLeaseIsRouted(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	ep, err := g.pick()
	if err != nil || ep != "127.0.0.1:9001" {
		t.Fatalf("pick = %q, %v; want the proven endpoint", ep, err)
	}
}

func TestChallengeIsChosenAtTheViewBlockAndNamesTheEndpoint(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(42, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	pr := &fakeProber{}
	_, b := builderFor(t, src, pr)
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pr.calls) != 1 {
		t.Fatalf("probes = %d, want 1", len(pr.calls))
	}
	c := pr.calls[0]
	if c.FinalizedBlock != 42 || c.Address != "127.0.0.1:9001" || c.Lease != 1 || c.Account != [32]byte{2} {
		t.Fatalf("challenge does not carry the view: %+v", c)
	}
}

// A revoked lease must stop routing at the next refresh, even though its
// observation deadline is an hour away (the revocation bound).
func TestRevokedLeaseStopsRoutingAtTheNextRefresh(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	src.view = viewWith(12, map[uint64]Target{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("revoked lease still routed: %v", err)
	}
}

func TestAFailedProofRoutesNothing(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	pr := &fakeProber{fail: map[string]bool{"127.0.0.1:9001": true}}
	g, b := builderFor(t, src, pr)
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("an unproven lease was routed: %v", err)
	}
}

// A registry read that fails clears the group: the gateway does not keep
// routing on a view it cannot confirm.
func TestAFailedReadClearsTheRoutes(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	src.err = errors.New("node unreachable")
	if err := b.Refresh(context.Background()); !errors.Is(err, ErrNoFinalizedView) {
		t.Fatalf("want ErrNoFinalizedView, got %v", err)
	}
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("routes kept after a failed read: %v", err)
	}
}

func TestAnUnknownGroupRoutesNothing(t *testing.T) {
	src := &fakeView{found: false}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); !errors.Is(err, ErrNoFinalizedView) {
		t.Fatalf("want ErrNoFinalizedView, got %v", err)
	}
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("an unknown group was routed: %v", err)
	}
}

// An endpoint the address policy refuses is never published, even when its
// probe passed. The refresh reports it.
func TestAnEndpointOutsideThePolicyIsNotPublished(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("10.0.0.1:443", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err == nil {
		t.Fatal("a private endpoint was published")
	}
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("a refused endpoint was routed: %v", err)
	}
}
