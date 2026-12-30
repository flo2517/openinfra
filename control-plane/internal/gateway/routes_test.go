package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

type fakeView struct {
	view  FinalizedView
	found bool
	err   error
}

func (f *fakeView) FinalizedView(context.Context, [32]byte, [32]byte) (FinalizedView, bool, error) {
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

type routeClock struct{ t time.Time }

func (c *routeClock) Now() time.Time { return c.t }

var testClock = &routeClock{t: time.Unix(1_000_000, 0)}

func builderFor(t *testing.T, src RouteSource, pr EndpointProber) (*Gateway, *RouteBuilder) {
	t.Helper()
	testClock.t = time.Unix(1_000_000, 0)
	g, err := New(Config{
		ListenAddr: "127.0.0.1:0", Group: []uint64{99}, Endpoints: map[uint64]string{99: "127.0.0.1:1"},
		AllowLoopbackEndpoints: true,
		NoOwnAddresses:         true, Quorum: 1, Now: testClock.Now, AllowedObservers: []string{SelfObserver},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRouteBuilder(g, src, pr, Group{Consumer: [32]byte{6}, Commitment: [32]byte{7}}, DefaultRouteTTL, testClock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return g, b
}

func viewWith(number uint64, targets map[uint64]Target) FinalizedView {
	return FinalizedView{Number: number, Hash: [32]byte{8}, Targets: targets}
}

func target(ep string, acct byte) Target {
	// The record's port is the port of its endpoint; the join compares it with the declared one.
	_, p, _ := net.SplitHostPort(ep)
	port, _ := strconv.Atoi(p)
	return Target{Endpoint: ep, Port: uint16(port), ContainerPort: uint16(port), Account: [32]byte{acct}, Genesis: [32]byte{1}, Key: []byte("key")}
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

// A failed read keeps the last proven routes until their observations expire
// at ttl (the revocation bound). After ttl they are gone.
func TestAFailedReadKeepsRoutesOnlyUntilTheBound(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	src.err = errors.New("node unreachable")
	testClock.t = testClock.t.Add(DefaultRouteTTL / 2)
	if err := b.Refresh(context.Background()); !errors.Is(err, ErrNoFinalizedView) {
		t.Fatalf("want ErrNoFinalizedView, got %v", err)
	}
	if _, err := g.pick(); err != nil {
		t.Fatalf("routes dropped inside the bound: %v", err)
	}
	testClock.t = testClock.t.Add(DefaultRouteTTL)
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("routes outlived the bound: %v", err)
	}
}

// A revoked lease keeps routing through a failed read only until the bound.
func TestRevocationDuringAFailedReadEndsAtTheBound(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	src.err = errors.New("node unreachable")
	testClock.t = testClock.t.Add(DefaultRouteTTL + time.Second)
	_ = b.Refresh(context.Background())
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("a revoked tenant outlived the bound: %v", err)
	}
}

// A target outside the address policy is skipped; the rest of the group routes.
func TestABadProviderDoesNotTakeTheGroupDown(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{
		1: target("127.0.0.1:9001", 2),
		2: target("10.0.0.1:443", 3),
	})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatalf("a refused lease failed the whole refresh: %v", err)
	}
	ep, err := g.pick()
	if err != nil || ep != "127.0.0.1:9001" {
		t.Fatalf("pick = %q, %v; want the good lease only", ep, err)
	}
}

func TestJitterStaysWithinTenPercent(t *testing.T) {
	base := 10 * time.Second
	for _, r := range []float64{0, 0.25, 0.5, 0.99} {
		d := Jittered(base, r)
		if d < 9*time.Second || d > 11*time.Second {
			t.Fatalf("jitter %v out of range for r=%v", d, r)
		}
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
// probe would pass, and the refresh does not fail for it.
func TestAnEndpointOutsideThePolicyIsNotPublished(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("10.0.0.1:443", 2)})}
	g, b := builderFor(t, src, &fakeProber{})
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if _, err := g.pick(); !errors.Is(err, replicaroute.ErrNoRoutableReplica) {
		t.Fatalf("a refused endpoint was routed: %v", err)
	}
}

type slowProber struct{ delay time.Duration }

func (s slowProber) Probe(ctx context.Context, _ string, _ []byte, _ Challenge) error {
	select {
	case <-time.After(s.delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// GR3: probes run together, so a refresh with several slow probes takes about
// one probe's time, not the sum.
func TestProbesRunTogether(t *testing.T) {
	targets := map[uint64]Target{}
	for i := uint64(1); i <= 5; i++ {
		targets[i] = target(fmt.Sprintf("127.0.0.1:%d", 9000+i), 2)
	}
	src := &fakeView{found: true, view: viewWith(10, targets)}
	_, b := builderFor(t, src, slowProber{delay: 300 * time.Millisecond})
	start := time.Now()
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("five 300 ms probes took %v; they should run together", took)
	}
	if len(b.Routed()) != 5 {
		t.Fatalf("routed %d leases, want 5", len(b.Routed()))
	}
}

// LeaseOver runs on the own-domain sweep's goroutine while the builder refreshes on its own, and
// Routed is read from others: none of them may touch the route maps unlocked. Run with
// -race, which fails on the unlocked version.
func TestLeaseOverAndRoutedRaceNoRefresh(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{1: target("127.0.0.1:9001", 2)})}
	_, b := builderFor(t, src, &fakeProber{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			b.LeaseOver(uint64(i % 4))
			_ = b.Routed()
		}
	}()
	for i := 0; i < 50; i++ {
		if err := b.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	<-done
}
