package gateway

import (
	"context"
	"testing"
)

// The chain says lease 7 is Active at endpoint 127.0.0.1:443. Nothing routes
// until a declaration opens it.
func joinedBuilder(t *testing.T, view FinalizedView, d *Declared) (*Gateway, *RouteBuilder) {
	t.Helper()
	j, err := NewJoined(&fakeView{view: view, found: true}, d)
	if err != nil {
		t.Fatal(err)
	}
	g, b := builderFor(t, j, &fakeProber{})
	return g, b
}

func chainView(number uint64) FinalizedView {
	return viewWith(number, map[uint64]Target{7: target("127.0.0.1:443", 1)})
}

func TestNoDeclarationNoRoute(t *testing.T) {
	_, b := joinedBuilder(t, chainView(100), NewDeclared())
	if err := b.Refresh(context.Background()); err != nil || len(b.Routed()) != 0 {
		t.Fatalf("an undeclared lease must not route: routed=%v err=%v", b.Routed(), err)
	}
}

func TestAnAcceptedDeclarationRoutes(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	dec, err := c.Decide(context.Background(), d, 100)
	if err != nil || !dec.Open {
		t.Fatalf("decision = %+v, %v; want open", dec, err)
	}
	joined := NewDeclared()
	joined.Apply(d, dec)
	_, b := joinedBuilder(t, chainView(100), joined)
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := b.Routed(); len(got) != 1 || got[0] != 7 {
		t.Fatalf("routed = %v; want [7]", got)
	}
}

func TestAWithdrawalStopsTheRouteAtOnce(t *testing.T) {
	c, _, d, _, key := callerFixture(t, activeFacts())
	joined := NewDeclared()
	dec, _ := c.Decide(context.Background(), d, 100)
	joined.Apply(d, dec)

	w := d
	w.Revision = d.Revision + 1
	w.Expiry = 99 // expired at head 100: a withdrawal
	w, err := Sign(key, w)
	if err != nil {
		t.Fatal(err)
	}
	wdec, err := c.Decide(context.Background(), w, 100)
	if err != nil || wdec.Open || !wdec.Recorded {
		t.Fatalf("withdrawal = %+v, %v; want closed and recorded", wdec, err)
	}
	joined.Apply(w, wdec)

	view, found, err := (&Joined{inner: &fakeView{view: chainView(100), found: true}, declared: joined}).FinalizedView(context.Background(), [32]byte{7})
	if err != nil || !found || len(view.Targets) != 0 {
		t.Fatalf("after withdrawal the view still lists targets: %+v", view.Targets)
	}
}

func TestAnExpiredDeclarationIsNotListedAtItsBlock(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	dec, _ := c.Decide(context.Background(), d, 100)
	joined.Apply(d, dec)

	j := &Joined{inner: &fakeView{view: chainView(d.Expiry), found: true}, declared: joined}
	view, _, _ := j.FinalizedView(context.Background(), [32]byte{7})
	if len(view.Targets) != 0 {
		t.Fatal("a lease must not route at or after its declaration's expiry")
	}
}

func TestAnEndpointOtherThanThePublishedOneIsNotListed(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	dec, _ := c.Decide(context.Background(), d, 100)
	joined.Apply(d, dec)

	view := viewWith(100, map[uint64]Target{7: target("127.0.0.1:444", 1)})
	j := &Joined{inner: &fakeView{view: view, found: true}, declared: joined}
	got, _, _ := j.FinalizedView(context.Background(), [32]byte{7})
	if len(got.Targets) != 0 {
		t.Fatal("the chain endpoint must match the endpoint the Agent published (GR1)")
	}
}

func TestARefusedOlderRevisionLeavesTheRouteOpen(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	dec, _ := c.Decide(context.Background(), d, 100)
	joined.Apply(d, dec)

	older := d
	older.Revision = d.Revision - 1
	odec, _ := c.Decide(context.Background(), older, 100)
	joined.Apply(older, odec)

	j := &Joined{inner: &fakeView{view: chainView(100), found: true}, declared: joined}
	got, _, _ := j.FinalizedView(context.Background(), [32]byte{7})
	if len(got.Targets) != 1 {
		t.Fatal("a refused older revision must not change the open route")
	}
}

func TestAChainErrorPassesThroughUnchanged(t *testing.T) {
	j := &Joined{inner: &fakeView{err: errJoinNeedsSources}, declared: NewDeclared()}
	if _, _, err := j.FinalizedView(context.Background(), [32]byte{7}); err == nil {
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
