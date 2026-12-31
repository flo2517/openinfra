package gateway

import (
	"testing"
	"time"
)

// Taking a consumer out ends its names and their connections, closes its open join entries, and only
// then removes it from the caller's served set. The other consumer keeps all three.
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

	names, entries := Retire(a, l, d, caller, [][32]byte{b})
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
