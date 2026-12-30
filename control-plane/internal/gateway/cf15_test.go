package gateway

import (
	"bufio"
	"errors"
	"net"
	"testing"
	"time"
)

// A connection already open through a lease closes when the lease is forgotten, and when SetRoutes
// removes the lease from the group. Other leases' connections stay open.
func TestOpenConnectionsCloseWhenTheirLeaseIsDropped(t *testing.T) {
	a := startReplica(t, "a")
	b := startReplica(t, "b")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1, 2},
		Endpoints: map[uint64]string{1: a.ln.Addr().String(), 2: b.ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"},
	})
	observe(g, 1, true, 1, clk)
	observe(g, 2, true, 1, clk)

	open := func(want string) (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", g.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		for i := 0; i < 4; i++ {
			// Round-robin: send one line on each fresh connection until the reply names the wanted replica.
			_, _ = c.Write([]byte("x\n"))
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if len(line) >= len(want) && line[:len(want)] == want {
				return c, r
			}
			c.Close()
			c, _ = net.Dial("tcp", g.Addr().String())
			r = bufio.NewReader(c)
		}
		t.Fatalf("could not reach replica %s", want)
		return nil, nil
	}

	cA, rA := open("a")
	defer cA.Close()
	cB, rB := open("b")
	defer cB.Close()

	g.Forget(1)

	// The close must come from the drop, not from a timeout: the read must end well before its deadline,
	// and with a closed connection rather than a timeout.
	_ = cA.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, err := rA.ReadString('\n')
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) || time.Since(start) > time.Second {
		t.Fatalf("a connection of a forgotten lease must close at once, got %v after %v", err, time.Since(start))
	}

	_ = cB.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cB.Write([]byte("still\n"))
	if line, err := rB.ReadString('\n'); err != nil || line != "b:still\n" {
		t.Fatalf("another lease's connection must stay open, got %q %v", line, err)
	}

	// SetRoutes removing lease 2 from the group closes its connection too.
	if err := g.SetRoutes([]uint64{}, map[uint64]string{}); err != nil {
		t.Fatal(err)
	}
	_ = cB.SetReadDeadline(time.Now().Add(2 * time.Second))
	start = time.Now()
	_, err = rB.ReadString('\n')
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) || time.Since(start) > time.Second {
		t.Fatalf("a connection of a lease removed by SetRoutes must close at once, got %v", err)
	}
}

// A connection dialled before its lease was dropped is refused when it is tracked.
func TestAConnectionDialledAcrossADropIsNotKept(t *testing.T) {
	a := startReplica(t, "a")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: a.ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"},
	})
	observe(g, 1, true, 1, clk)
	lease, ep, gen, err := g.pickLease()
	if err != nil {
		t.Fatal(err)
	}
	g.Forget(lease) // the lease is dropped while the gateway is still dialling
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, ok := g.track(lease, gen, ep, client, server); ok {
		t.Fatal("a connection picked before a drop must not be tracked")
	}
}

// A newer record with another address closes the connections that dialled the old one.
func TestAnAddressChangeClosesTheOpenConnections(t *testing.T) {
	a := startReplica(t, "a")
	b := startReplica(t, "b")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: a.ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"},
	})
	observe(g, 1, true, 1, clk)
	c, err := net.Dial("tcp", g.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	_, _ = c.Write([]byte("first\n"))
	if line, err := r.ReadString('\n'); err != nil || line != "a:first\n" {
		t.Fatalf("setup: %q %v", line, err)
	}
	if err := g.SetRoutes([]uint64{1}, map[uint64]string{1: b.ln.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, err = r.ReadString('\n')
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) || time.Since(start) > time.Second {
		t.Fatalf("a connection to the old address must close at once, got %v after %v", err, time.Since(start))
	}
}
