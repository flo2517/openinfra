package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// The chain says lease 7 is Active at endpoint 127.0.0.1:443. Nothing routes
// until a declaration opens it.
func joinedBuilder(t *testing.T, view FinalizedView, d *Declared) (*Gateway, *RouteBuilder) {
	t.Helper()
	j, err := NewJoined(&fakeView{view: view, found: true}, d)
	if err != nil {
		t.Fatal(err)
	}
	return builderFor(t, j, &fakeProber{})
}

func chainView(number uint64) FinalizedView {
	return viewWith(number, map[uint64]Target{7: target("127.0.0.1:443", 1)})
}

func joinedView(t *testing.T, d *Declared, number uint64) FinalizedView {
	t.Helper()
	j := &Joined{inner: &fakeView{view: chainView(number), found: true}, declared: d}
	v, _, err := j.FinalizedView(context.Background(), [32]byte{6}, [32]byte{7})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNoDeclarationNoRoute(t *testing.T) {
	_, b := joinedBuilder(t, chainView(100), NewDeclared())
	if err := b.Refresh(context.Background()); err != nil || len(b.Routed()) != 0 {
		t.Fatalf("an undeclared lease must not route: routed=%v err=%v", b.Routed(), err)
	}
}

func TestAnAcceptedDeclarationRoutes(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	if dec, err := joined.Decide(context.Background(), c, d, 100); err != nil || !dec.Open {
		t.Fatalf("decision = %+v, %v; want open", dec, err)
	}
	_, b := joinedBuilder(t, chainView(100), joined)
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := b.Routed(); len(got) != 1 || got[0] != 7 {
		t.Fatalf("routed = %v; want [7]", got)
	}
}

func TestAWithdrawalStopsTheRouteAtTheNextRefresh(t *testing.T) {
	c, _, d, _, key := callerFixture(t, activeFacts())
	joined := NewDeclared()
	joined.Decide(context.Background(), c, d, 100)

	w := d
	w.Revision = d.Revision + 1
	w.Expiry = 99 // expired at head 100: a withdrawal
	w, err := Sign(key, w)
	if err != nil {
		t.Fatal(err)
	}
	wdec, err := joined.Decide(context.Background(), c, w, 100)
	if err != nil || wdec.Open || !wdec.Recorded {
		t.Fatalf("withdrawal = %+v, %v; want closed and recorded", wdec, err)
	}
	if v := joinedView(t, joined, 100); len(v.Targets) != 0 {
		t.Fatal("after a withdrawal the chain view still lists the lease")
	}
}

// GJ1: an opening at revision N applied after the withdrawal at N+1 must not
// reopen the route, whatever order the decisions arrive in.
func TestAnOlderOpeningAppliedAfterAWithdrawalDoesNotReopen(t *testing.T) {
	c, _, d, _, key := callerFixture(t, activeFacts())
	joined := NewDeclared()
	open, _ := joined.Decide(context.Background(), c, d, 100)

	w := d
	w.Revision = d.Revision + 1
	w.Expiry = 99
	w, _ = Sign(key, w)
	withdrawal, _ := c.Decide(context.Background(), w, 100)

	joined.mu.Lock()
	joined.record(w, withdrawal)
	joined.record(d, open) // the stale opening arrives second
	joined.mu.Unlock()

	if v := joinedView(t, joined, 100); len(v.Targets) != 0 {
		t.Fatal("a stale opening reopened a withdrawn route (GJ1)")
	}
}

func TestAnEqualRevisionCannotReplaceTheApplied(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	open, _ := joined.Decide(context.Background(), c, d, 100)

	joined.mu.Lock()
	joined.record(d, Decision{Recorded: true}) // same revision, closing
	joined.record(d, open)                     // same revision, opening again
	joined.mu.Unlock()

	if v := joinedView(t, joined, 100); len(v.Targets) != 1 {
		t.Fatal("a revision equal to the applied one must not change the route")
	}
}

func TestAnExpiredDeclarationIsNotListedAtItsBlock(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	joined.Decide(context.Background(), c, d, 100)

	if v := joinedView(t, joined, d.Expiry); len(v.Targets) != 0 {
		t.Fatal("a lease must not route at or after its declaration's expiry")
	}
}

func TestAnEndpointOtherThanThePublishedOneIsNotListed(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	joined.Decide(context.Background(), c, d, 100)

	view := viewWith(100, map[uint64]Target{7: target("127.0.0.1:444", 1)})
	j := &Joined{inner: &fakeView{view: view, found: true}, declared: joined}
	got, _, _ := j.FinalizedView(context.Background(), [32]byte{6}, [32]byte{7})
	if len(got.Targets) != 0 {
		t.Fatal("the chain endpoint must match the endpoint the Agent published (GR1)")
	}
}

func TestARefusedOlderRevisionLeavesTheRouteOpen(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	joined.Decide(context.Background(), c, d, 100)

	older := d
	older.Revision = d.Revision - 1
	joined.Decide(context.Background(), c, older, 100)

	if v := joinedView(t, joined, 100); len(v.Targets) != 1 {
		t.Fatal("a refused older revision must not change the open route")
	}
}

func TestAChainErrorPassesThroughUnchanged(t *testing.T) {
	j := &Joined{inner: &fakeView{err: errJoinNeedsSources}, declared: NewDeclared()}
	if _, _, err := j.FinalizedView(context.Background(), [32]byte{6}, [32]byte{7}); err == nil {
		t.Fatal("a chain read error must reach the route builder")
	}
}

func TestJoinNeedsBothSources(t *testing.T) {
	if _, err := NewJoined(nil, NewDeclared()); err == nil {
		t.Fatal("a join without a chain source must be refused")
	}
	if _, err := NewJoined(&fakeView{}, nil); err == nil {
		t.Fatal("a join without a declared set must be refused")
	}
}

func TestDecideNeedsACaller(t *testing.T) {
	if _, err := NewDeclared().Decide(context.Background(), nil, IngressDeclaration{}, 1); err == nil {
		t.Fatal("Decide without a caller must be refused")
	}
}

// blockingLeases holds every chain read until release is closed.
type blockingLeases struct {
	release chan struct{}
	facts   LeaseFacts
}

func (b *blockingLeases) LeaseFacts(ctx context.Context, _ uint64) (LeaseFacts, bool, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return b.facts, true, nil
}

// A slow chain read in the caller must not hold up the route source (GJ2 review).
func TestASlowCallerDoesNotBlockTheRouteSource(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	slow := &blockingLeases{release: make(chan struct{}), facts: activeFacts()}
	slow.facts.Consumer = d.Account
	c.reader = slow
	joined := NewDeclared()

	done := make(chan struct{})
	go func() {
		joined.Decide(context.Background(), c, d, 100)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond) // the caller is now inside its chain read

	read := make(chan struct{})
	go func() {
		joinedView(t, joined, 100)
		close(read)
	}()
	select {
	case <-read:
	case <-time.After(2 * time.Second):
		t.Fatal("the route source waited for a caller's chain read")
	}
	close(slow.release)
	<-done
}

// GJ4: an expired opening drops its endpoint and expiry, but keeps the revision
// floor, so an older opening that arrives later still cannot reopen the route.
func TestAnExpiredOpeningIsDroppedButItsFloorKeepsGJ1(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	open, _ := joined.Decide(context.Background(), c, d, 100)

	joinedView(t, joined, d.Expiry) // the view's block ends the declaration

	joined.mu.Lock()
	r := joined.routes[7]
	joined.record(d, open) // a replay of the same revision
	joined.mu.Unlock()
	if r.open || r.endpoint != "" || r.expiry != 0 || r.revision != d.Revision {
		t.Fatalf("expired entry = %+v; want closed, no endpoint, floor kept", r)
	}
	if got := joined.routes[7]; got.open {
		t.Fatal("a replay of the floor revision reopened the expired route")
	}
}

// GJ6: a newer revision the caller stored closes the old route even when the
// caller then refuses it, for a port that is not the published one or an expiry
// further away than one day. The tenant must sign a new revision to reopen.
func TestARecordedRefusalClosesTheOldRoute(t *testing.T) {
	refusals := map[string]func(d IngressDeclaration) IngressDeclaration{
		"a port that is not the published one": func(d IngressDeclaration) IngressDeclaration { d.Port = 8443; return d },
		"an expiry further than one day":       func(d IngressDeclaration) IngressDeclaration { d.Expiry = 100 + MaxIngressExpiryBlocks + 1; return d },
	}
	for name, change := range refusals {
		t.Run(name, func(t *testing.T) {
			c, _, d, _, key := callerFixture(t, activeFacts())
			joined := NewDeclared()
			if dec, err := joined.Decide(context.Background(), c, d, 100); err != nil || !dec.Open {
				t.Fatalf("setup: decision = %+v, %v; want open", dec, err)
			}
			n := change(d)
			n.Revision = d.Revision + 1
			n, err := Sign(key, n)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := joined.Decide(context.Background(), c, n, 100)
			if err == nil || dec.Open || !dec.Recorded {
				t.Fatalf("refusal = %+v, %v; want refused and recorded", dec, err)
			}
			if v := joinedView(t, joined, 100); len(v.Targets) != 0 {
				t.Fatal("a recorded refusal left the old route listed (GJ6)")
			}
		})
	}
}

// The real caller and the real revision store across a restart. The join is
// memory only, so it starts empty; the store refuses an older revision, and the
// newest declaration, presented again, opens the route (GR6c).
func TestRestartWithTheRealCallerAndStore(t *testing.T) {
	ctx := context.Background()
	key := ingressKey(t)
	d, err := Sign(key, ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	facts := activeFacts()
	facts.Consumer = d.Account
	path := filepath.Join(t.TempDir(), "rev.log")
	clk := &storeClock{t: time.Unix(1, 0)}
	open := func() (*RevisionStore, *IngressCaller) {
		store, err := OpenRevisionStore(path, clk.now)
		if err != nil {
			t.Fatal(err)
		}
		store.minInterval = 0
		c, err := NewIngressCaller(callerGateway, ingressDraft().Genesis, &fakeLeases{facts: facts, found: true}, store)
		if err != nil {
			t.Fatal(err)
		}
		return store, c
	}

	store, c := open()
	joined := NewDeclared()
	if dec, err := joined.Decide(ctx, c, d, 100); err != nil || !dec.Open {
		t.Fatalf("before restart: %+v, %v; want open", dec, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, c = open()
	defer store.Close()
	joined = NewDeclared()

	older := d
	older.Revision = d.Revision - 1
	if older, err = Sign(key, older); err != nil {
		t.Fatal(err)
	}
	if dec, _ := joined.Decide(ctx, c, older, 100); dec.Open {
		t.Fatal("after a restart an older revision opened a route")
	}
	if v := joinedView(t, joined, 100); len(v.Targets) != 0 {
		t.Fatal("after a restart an older revision listed a route")
	}

	if dec, err := joined.Decide(ctx, c, d, 100); err != nil || !dec.Open {
		t.Fatalf("the newest declaration presented again: %+v, %v; want open", dec, err)
	}
	if v := joinedView(t, joined, 100); len(v.Targets) != 1 {
		t.Fatal("the newest declaration presented again did not route")
	}
}
