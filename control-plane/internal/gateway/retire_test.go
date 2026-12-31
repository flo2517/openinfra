package gateway

import (
	"errors"
	"testing"
	"time"
)

// Taking a consumer out ends its names and their connections, its place in the caller's served set and
// its open join entries. The other consumer keeps all three.
func TestRetireEndsTheConsumersNamesEntriesAndServedAccount(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	gw := sniGateway(t, startSNIReplica(t, "r"), clk)
	a, b := [32]byte{1}, [32]byte{2}
	if err := l.SetRouteFor("one.example.test", a, gw); err != nil {
		t.Fatal(err)
	}
	if err := l.SetRouteFor("two.example.test", b, gw); err != nil {
		t.Fatal(err)
	}
	gone := openSNI(t, l.Addr(), "one.example.test")

	d := NewDeclared()
	d.routes[10] = declaredRoute{revision: 1, open: true, consumer: a, port: 443}
	d.routes[11] = declaredRoute{revision: 1, open: true, consumer: b, port: 443}
	caller := &IngressCaller{}
	caller.SetServedConsumers([][32]byte{a, b})

	names, entries := Retire(a, l, d, caller)
	if names != 1 || entries != 1 {
		t.Fatalf("retired %d names and %d entries, want one of each", names, entries)
	}
	wantClosed(t, gone, "the connection of a name of the consumer taken out")
	if _, ok := l.ownedNames()["one.example.test"]; ok {
		t.Fatal("a name of the consumer taken out is still served")
	}
	if _, ok := l.ownedNames()["two.example.test"]; !ok {
		t.Fatal("another consumer's name was removed")
	}
	if !d.routes[11].open {
		t.Fatal("another consumer's join entry was closed")
	}
	if caller.serves(a) || !caller.serves(b) {
		t.Fatal("the served set does not hold only the consumer that stays")
	}
}

// A declaration decided while its consumer was still served, and applied after the consumer was taken
// out, opens nothing. Its revision is kept, so the same declaration cannot open the lease later.
func TestADeclarationInProgressDoesNotReopenAConsumerTakenOut(t *testing.T) {
	d := NewDeclared()
	a, b := [32]byte{1}, [32]byte{2}
	caller := &IngressCaller{}
	caller.SetServedConsumers([][32]byte{a, b})
	decided := func(consumer [32]byte) Decision {
		return Decision{Open: true, Port: 443, Recorded: true, Consumer: consumer}
	}
	signed, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	first, second := signed, signed
	first.Lease, first.Revision = 10, 5
	second.Lease, second.Revision = 11, 5

	caller.StopServing(a)
	d.CloseConsumer(a)
	if dec, err := d.apply(caller, first, decided(a), nil); dec.Open || !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("the consumer is no longer served, but its declaration gave %+v, %v", dec, err)
	}
	if r := d.routes[10]; r.open || r.revision != 5 {
		t.Fatalf("the lease of the consumer taken out is %+v, want closed at revision 5", r)
	}
	if dec, err := d.apply(caller, second, decided(b), nil); !dec.Open || err != nil || !d.routes[11].open {
		t.Fatalf("the consumer still served must open its lease: %+v, %v", dec, err)
	}
}
