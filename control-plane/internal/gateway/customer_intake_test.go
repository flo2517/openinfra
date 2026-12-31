package gateway

import (
	"context"
	"net"
	"testing"
)

// Two customers have two joins and two callers. Each caller serves only its own consumer, so one
// customer's declarations never reach the other's join, and retiring one leaves the other's entries.
func TestTwoCustomersHaveSeparateJoinsAndServeOnlyTheirOwn(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	head := func(context.Context) (string, uint64, error) { return "0x1", 1, nil }
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	ca, err := NewCustomerIntake(a, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, head)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := NewCustomerIntake(b, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, head)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Declared == cb.Declared || ca.Caller == cb.Caller || ca.Intake == cb.Intake {
		t.Fatal("two customers share a join, a caller or an intake")
	}
	if !ca.Caller.serves(a) || ca.Caller.serves(b) || !cb.Caller.serves(b) || cb.Caller.serves(a) {
		t.Fatal("a customer's caller serves another customer's consumer")
	}
	ca.Declared.routes[10] = declaredRoute{revision: 1, open: true, consumer: a, port: 443}
	cb.Declared.routes[11] = declaredRoute{revision: 1, open: true, consumer: b, port: 443}
	if n := ca.Retire(); n != 1 {
		t.Fatalf("retiring a closed %d entries, want its one", n)
	}
	if !cb.Declared.routes[11].open {
		t.Fatal("retiring one customer closed another customer's entry")
	}
	if ca.Caller.serves(a) {
		t.Fatal("a retired customer is still served")
	}
}

// A customer's intake listens on loopback only, as the other intakes do.
func TestACustomerIntakeListensOnLoopbackOnly(t *testing.T) {
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	c, err := NewCustomerIntake([32]byte{1}, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, func(context.Context) (string, uint64, error) { return "0x1", 1, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Intake.Listen("192.0.2.10:0"); err != ErrIntakeNotLoopback {
		t.Fatalf("err = %v; want ErrIntakeNotLoopback", err)
	}
	ln, err := c.Intake.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, ok := ln.Addr().(*net.TCPAddr); !ok {
		t.Fatal("the listener is not TCP")
	}
}
