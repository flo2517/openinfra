package gateway

import (
	"errors"
	"testing"
	"time"
)

// A name served for one customer refuses a second customer, and the first keeps it.
func TestASecondCustomerCannotClaimAServedName(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	a, b := [32]byte{1}, [32]byte{2}
	if err := l.SetRouteFor("shop.example.test", a, sniGateway(t, startSNIReplica(t, "a"), clk)); err != nil {
		t.Fatal(err)
	}
	if err := l.SetRouteFor("shop.example.test", b, sniGateway(t, startSNIReplica(t, "b"), clk)); !errors.Is(err, ErrNameOwned) {
		t.Fatalf("a second customer claimed a served name: %v", err)
	}
	if err := l.SetRoute("shop.example.test", sniGateway(t, startSNIReplica(t, "c"), clk)); !errors.Is(err, ErrNameOwned) {
		t.Fatalf("a plain route replaced a customer's name: %v", err)
	}
	if err := l.SetRouteFor("shop.example.test", a, sniGateway(t, startSNIReplica(t, "a2"), clk)); err != nil {
		t.Fatalf("the first customer could not set its gateway again: %v", err)
	}
}

// One customer's limit covers all its names together: names do not multiply it.
func TestACustomersLimitCoversAllItsNames(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{MaxConnsPerCustomer: 2})
	a, b := [32]byte{1}, [32]byte{2}
	for _, n := range []string{"one.example.test", "two.example.test"} {
		if err := l.SetRouteFor(n, a, sniGateway(t, startSNIReplica(t, n), clk)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.SetRouteFor("other.example.test", b, sniGateway(t, startSNIReplica(t, "other"), clk)); err != nil {
		t.Fatal(err)
	}
	openSNI(t, l.Addr(), "one.example.test")
	openSNI(t, l.Addr(), "two.example.test")
	if got, err := sniSend(t, l.Addr(), clientHelloFor("one.example.test")); err == nil {
		t.Fatalf("a third connection of one customer was admitted: %q", got)
	}
	openSNI(t, l.Addr(), "other.example.test")
}

// A connection closes with its name's removal, and frees its place in the customer's count.
func TestRemovingAnOwnedNameFreesItsCustomerPlaces(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{MaxConnsPerCustomer: 1})
	a := [32]byte{1}
	if err := l.SetRouteFor("shop.example.test", a, sniGateway(t, startSNIReplica(t, "a"), clk)); err != nil {
		t.Fatal(err)
	}
	c := openSNI(t, l.Addr(), "shop.example.test")
	if closed := l.RemoveRoute("shop.example.test"); closed != 1 {
		t.Fatalf("closed %d connections, want 1", closed)
	}
	wantClosed(t, c, "the connection of a removed name")
	if err := l.SetRouteFor("shop.example.test", a, sniGateway(t, startSNIReplica(t, "a2"), clk)); err != nil {
		t.Fatal(err)
	}
	openSNI(t, l.Addr(), "shop.example.test")
}

// A customer with no name cannot be given one.
func TestARouteNeedsItsCustomer(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	if err := l.SetRouteFor("shop.example.test", [32]byte{}, sniGateway(t, startSNIReplica(t, "a"), clk)); !errors.Is(err, ErrNoCustomer) {
		t.Fatalf("a route with no customer: %v", err)
	}
}

// A customer's own-domain names are in the same count, and a refused connection leaves no trace in it.
func TestACustomersOwnDomainsShareItsLimit(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{MaxConnsPerCustomer: 2})
	routes := &fakeOwnRoutes{}
	routes.set("one.example.test", 7)
	routes.set("two.example.test", 7)
	routes.set("other.example.test", 8)
	gw := ownSNIGateway(t, clk, map[uint64]*sniReplica{7: startSNIReplica(t, "7"), 8: startSNIReplica(t, "8")})
	if err := l.SetOwnRoutes(routes, gw); err != nil {
		t.Fatal(err)
	}
	// The fake's account of lease 7: the same customer also has a name set by the operator.
	if err := l.SetRouteFor("set.example.test", [32]byte{7}, sniGateway(t, startSNIReplica(t, "set"), clk)); err != nil {
		t.Fatal(err)
	}
	openSNI(t, l.Addr(), "one.example.test")
	openSNI(t, l.Addr(), "two.example.test")
	for _, n := range []string{"one.example.test", "two.example.test", "set.example.test"} {
		if got, err := sniSend(t, l.Addr(), clientHelloFor(n)); err == nil {
			t.Fatalf("%s: a third connection of one customer was admitted: %q", n, got)
		}
	}
	openSNI(t, l.Addr(), "other.example.test")
	l.CutLease("one.example.test", 7)
	waitNoCount(t, l, [32]byte{7}, 1)
	openSNI(t, l.Addr(), "set.example.test")
}

func waitNoCount(t *testing.T, l *SNIListener, customer [32]byte, want int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		n := l.liveByCustomer[customer]
		l.mu.Unlock()
		if n == want {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the customer's count is %d, want %d", n, want)
		}
	}
}

// A name a customer has proved as its own domain cannot be taken by a route set for somebody else.
func TestAProvenNameCannotBeSetForAnotherCustomer(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	routes := &fakeOwnRoutes{}
	routes.set("shop.example.test", 7)
	if err := l.SetOwnRoutes(routes, ownSNIGateway(t, clk, map[uint64]*sniReplica{7: startSNIReplica(t, "7")})); err != nil {
		t.Fatal(err)
	}
	gw := sniGateway(t, startSNIReplica(t, "b"), clk)
	if err := l.SetRouteFor("shop.example.test", [32]byte{2}, gw); !errors.Is(err, ErrNameOwned) {
		t.Fatalf("a proven name was set for another customer: %v", err)
	}
	if err := l.SetRoute("shop.example.test", gw); !errors.Is(err, ErrNameOwned) {
		t.Fatalf("a proven name was set as a plain route: %v", err)
	}
}

// The limit per customer must leave places for somebody else.
func TestTheLimitPerCustomerIsBelowTheTotal(t *testing.T) {
	if _, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0", MaxConns: 8, MaxConnsPerCustomer: 8}); !errors.Is(err, ErrCustomerFillsListener) {
		t.Fatalf("one customer may fill the listener: %v", err)
	}
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if l.cfg.MaxConnsPerCustomer*4 != l.cfg.MaxConns {
		t.Fatalf("by default %d of %d places for one customer", l.cfg.MaxConnsPerCustomer, l.cfg.MaxConns)
	}
}
