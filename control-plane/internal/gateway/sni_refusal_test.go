package gateway

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A plain route whose Agent refuses the opening is dialled once, and the visitor's connection
// ends. Before the fix, the loop picked the same target again after each refusal.
func TestAPlainRouteDialsOnceWhenTheAgentRefusesTheOpening(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var dials atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			c.Close() // the opening's nonce never comes: the dial is refused
		}
	}()
	rep := &sniReplica{ln: ln}
	g := sniGateway(t, rep, clk)
	if err := g.SetRouteTargets([]uint64{1}, map[uint64]Target{1: {Endpoint: ln.Addr().String(), ContainerPort: 8080}}); err != nil {
		t.Fatal(err)
	}
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute("a.example.test", g); err != nil {
		t.Fatal(err)
	}
	sniSend(t, l.Addr(), clientHelloFor("a.example.test"))
	time.Sleep(300 * time.Millisecond)
	if n := dials.Load(); n != 1 {
		t.Fatalf("a plain route dialled %d times after one refused opening; want 1", n)
	}
}
