package gateway

import (
	"errors"
	"net"
	"testing"
	"time"
)

// One customer's new connections a second are one count over all its names: names do not
// multiply the rate. Another customer is not refused by it, and a new second has the rate again.
func TestACustomersNewConnectionsAreRatedAcrossItsNames(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{MaxNewPerSecond: 8, MaxNewPerSecondPerCustomer: 2})
	now := clk.now
	l.nowFn = func() time.Time { return now }
	a, b := [32]byte{1}, [32]byte{2}
	for n, c := range map[string][32]byte{"x.example.test": a, "y.example.test": a, "z.example.test": a, "other.example.test": b} {
		if err := l.SetRouteFor(n, c, sniGateway(t, startSNIReplica(t, n), clk)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, ok := l.admitRoute("x.example.test", "192.0.2.1", pipeConnOne(t)); !ok {
		t.Fatal("the first connection of the customer was refused")
	}
	if _, _, ok := l.admitRoute("y.example.test", "192.0.2.2", pipeConnOne(t)); !ok {
		t.Fatal("the second name of the customer was refused within its rate")
	}
	if _, _, ok := l.admitRoute("z.example.test", "192.0.2.3", pipeConnOne(t)); ok {
		t.Fatal("a third connection of one customer in a second was admitted")
	}
	if _, _, ok := l.admitRoute("other.example.test", "192.0.2.4", pipeConnOne(t)); !ok {
		t.Fatal("another customer was refused by the first one's rate")
	}
	now = now.Add(time.Second)
	if _, _, ok := l.admitRoute("z.example.test", "192.0.2.3", pipeConnOne(t)); !ok {
		t.Fatal("the customer has no rate in the next second")
	}
}

// The customer's rate must leave room for others: it is below the listener's rate.
func TestTheCustomerRateIsBelowTheListenersRate(t *testing.T) {
	if _, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0", MaxNewPerSecond: 8, MaxNewPerSecondPerCustomer: 8}); !errors.Is(err, ErrCustomerFillsListener) {
		t.Fatalf("one customer may take the whole rate: %v", err)
	}
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if l.cfg.MaxNewPerSecondPerCustomer*4 != l.cfg.MaxNewPerSecond {
		t.Fatalf("by default %d of %d new connections a second for one customer", l.cfg.MaxNewPerSecondPerCustomer, l.cfg.MaxNewPerSecond)
	}
}

// pipeConnOne is the client end of a pipe, closed with the test.
func pipeConnOne(t *testing.T) net.Conn {
	t.Helper()
	c, _ := pipeConn(t)
	return c
}
