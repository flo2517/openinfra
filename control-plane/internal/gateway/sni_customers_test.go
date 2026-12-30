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
