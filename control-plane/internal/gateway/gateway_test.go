package gateway

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

// fakeReplica is a local echo server that prefixes every line with its name.
type fakeReplica struct {
	name string
	ln   net.Listener
	mu   sync.Mutex
	hits int
}

func startReplica(t *testing.T, name string) *fakeReplica {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeReplica{name: name, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.hits++
			r.mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					fmt.Fprintf(c, "%s:%s\n", name, sc.Text())
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return r
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func observe(g *Gateway, lease uint64, healthy bool, seq uint64, clk *clock) {
	g.Record(replicaroute.Observation{
		Lease: lease, Observer: "obs-1", Sequence: seq, Healthy: healthy,
		Deadline: clk.Now().Add(10 * time.Second),
	})
}

// roundTrip sends one line through the gateway and returns the reply, or an
// error if the gateway closed the connection without answering.
func roundTrip(t *testing.T, addr net.Addr, line string) (string, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "%s\n", line)
	reply, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(reply), err
}

func startGateway(t *testing.T, cfg Config) (*Gateway, context.CancelFunc) {
	t.Helper()
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(2 * time.Second)
	for g.Addr() == nil {
		if time.Now().After(deadline) {
			t.Fatal("gateway did not start listening")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return g, cancel
}

func TestDisabledByDefaultRefusesToServe(t *testing.T) {
	g, err := New(Config{NoOwnAddresses: true,
		ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:1"}, AllowLoopbackEndpoints: true,
		Quorum: 1, Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Serve(context.Background()); err != ErrDisabled {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
	if g.Addr() != nil {
		t.Fatal("disabled gateway must not listen")
	}
}

func TestRefusesNonLoopbackListen(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.0.2.10:8080"} {
		_, err := New(Config{NoOwnAddresses: true, ListenAddr: addr, Group: []uint64{1},
			Endpoints: map[uint64]string{1: "127.0.0.1:1"}, Quorum: 1, Now: time.Now})
		if err != ErrNotLoopback {
			t.Fatalf("%s: want ErrNotLoopback, got %v", addr, err)
		}
	}
}

func TestRefusesEndpointlessReplica(t *testing.T) {
	_, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1, 2},
		Endpoints: map[uint64]string{1: "127.0.0.1:1"}, Quorum: 1, Now: time.Now})
	if err == nil {
		t.Fatal("a replica without an endpoint must be refused")
	}
}

func TestTrafficMovesWhenReplicaDiesAndStopsAfterHealthDeadline(t *testing.T) {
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

	got, err := roundTrip(t, g.Addr(), "hello")
	if err != nil || got != "a:hello" {
		t.Fatalf("both healthy: want a:hello, got %q (%v)", got, err)
	}

	// Replica a dies. Its observer now reports unhealthy.
	a.ln.Close()
	observe(g, 1, false, 2, clk)
	got, err = roundTrip(t, g.Addr(), "again")
	if err != nil || got != "b:again" {
		t.Fatalf("a down: want traffic on b, got %q (%v)", got, err)
	}

	// Replica b also stops reporting. Its last healthy observation expires, so
	// the route has no routable replica and the connection is closed.
	clk.Advance(11 * time.Second)
	before := b.hits
	_, err = roundTrip(t, g.Addr(), "none")
	if err == nil {
		t.Fatal("no routable replica: the client must not receive a reply")
	}
	if b.hits != before {
		// b was reachable and still counted as a hit: the refusal happened before dialing.
		t.Fatalf("a dial happened for an expired replica")
	}
	if g.Refused() != 1 {
		t.Fatalf("want 1 refusal, got %d", g.Refused())
	}
}

func TestUnhealthyReplicaIsNeverDialed(t *testing.T) {
	a := startReplica(t, "a")
	b := startReplica(t, "b")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1, 2},
		Endpoints: map[uint64]string{1: a.ln.Addr().String(), 2: b.ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"},
	})
	observe(g, 1, false, 1, clk)
	observe(g, 2, true, 1, clk)
	for i := 0; i < 5; i++ {
		if got, err := roundTrip(t, g.Addr(), "x"); err != nil || got != "b:x" {
			t.Fatalf("want b:x, got %q (%v)", got, err)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hits != 0 {
		t.Fatalf("unhealthy replica received %d connections", a.hits)
	}
}

func TestNewConnectionsSpreadRoundRobinAcrossRoutableReplicas(t *testing.T) {
	a := startReplica(t, "a")
	b := startReplica(t, "b")
	c := startReplica(t, "c")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1, 2, 3},
		Endpoints: map[uint64]string{1: a.ln.Addr().String(), 2: b.ln.Addr().String(), 3: c.ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"},
	})
	for _, l := range []uint64{1, 2, 3} {
		observe(g, l, true, 1, clk)
	}
	var got []string
	for i := 0; i < 6; i++ {
		r, err := roundTrip(t, g.Addr(), "p")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, r[:1])
	}
	want := "abcabc"
	if strings.Join(got, "") != want {
		t.Fatalf("want round-robin %s, got %s", want, strings.Join(got, ""))
	}
}

func TestConnectionBoundRefusesExtraClients(t *testing.T) {
	a := startReplica(t, "a")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: a.ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"}, MaxConnsPerSource: 2,
	})
	observe(g, 1, true, 1, clk)
	// Two held connections from 127.0.0.1 fill the per-source bound.
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", g.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		held = append(held, c)
		fmt.Fprintf(c, "hold\n")
		if r, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.HasPrefix(r, "a:") {
			t.Fatalf("held connection %d: %q %v", i, r, err)
		}
	}
	if _, err := roundTrip(t, g.Addr(), "third"); err == nil {
		t.Fatal("third connection from the same source must be refused")
	}
	if g.Limited() != 1 {
		t.Fatalf("want 1 limited connection, got %d", g.Limited())
	}
}

func TestIdleConnectionIsClosed(t *testing.T) {
	a := startReplica(t, "a")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: a.ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"}, IdleTimeout: 150 * time.Millisecond,
	})
	observe(g, 1, true, 1, clk)
	c, err := net.Dial("tcp", g.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
		t.Fatal("an idle connection with no traffic must be closed")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("idle close took %v, want about the idle timeout", time.Since(start))
	}
}

func TestHalfClosingClientStillReceivesTheResponse(t *testing.T) {
	a := startReplica(t, "a")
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
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "once\n")
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || strings.TrimSpace(reply) != "a:once" {
		t.Fatalf("half-closed client lost the response: %q %v", reply, err)
	}
}

func TestOneWayUploadIsNotCutByTheIdleTimeout(t *testing.T) {
	// The client streams for longer than the idle timeout while the backend
	// stays silent. Bytes in one direction keep the connection alive; the
	// backend receives every line.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		n := 0
		sc := bufio.NewScanner(c)
		for sc.Scan() {
			n++
		}
		received <- n
	}()
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: ln.Addr().String()},
		Quorum:    1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"}, IdleTimeout: 150 * time.Millisecond,
	})
	observe(g, 1, true, 1, clk)
	c, err := net.Dial("tcp", g.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const lines = 12 // about 300ms of traffic at 25ms intervals: twice the idle timeout
	for i := 0; i < lines; i++ {
		fmt.Fprintf(c, "line %d\n", i)
		time.Sleep(25 * time.Millisecond)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	select {
	case n := <-received:
		if n != lines {
			t.Fatalf("backend received %d of %d lines", n, lines)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("backend never finished receiving")
	}
}
