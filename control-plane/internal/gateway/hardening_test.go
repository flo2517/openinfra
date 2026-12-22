package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

// GW1: endpoints must be literal, public, and not the gateway's own address.
func TestEndpointPolicyRefusesForbiddenTargets(t *testing.T) {
	own := OwnSet{}
	refused := []string{
		"db.internal:5432",     // a name, resolved per connection
		"not an address",       // no port
		"169.254.169.254:80",   // cloud metadata (link-local)
		"10.0.0.1:5432",        // private
		"192.168.1.10:22",      // private
		"172.16.4.4:80",        // private
		"100.64.1.1:80",        // shared address space
		"0.0.0.0:80",           // unspecified
		"224.0.0.1:80",         // multicast
		"[::ffff:10.0.0.1]:80", // IPv4-mapped private
		"[fd00::1]:80",         // IPv6 unique local
		"[fe80::1]:80",         // IPv6 link-local
		"127.0.0.1:80",         // loopback, switch off
		"[::1]:22",             // loopback, switch off
		"8.8.8.8:0",            // port zero
		"8.8.8.8:70000",        // port out of range
	}
	for _, ep := range refused {
		if err := validateEndpoint(ep, false, own); !errors.Is(err, ErrEndpointRefused) {
			t.Errorf("%s: want ErrEndpointRefused, got %v", ep, err)
		}
	}
	if err := validateEndpoint("8.8.8.8:443", false, own); err != nil {
		t.Fatalf("a public literal must be accepted: %v", err)
	}
	if err := validateEndpoint("127.0.0.1:9", true, own); err != nil {
		t.Fatalf("loopback with the development switch must be accepted: %v", err)
	}
	if err := validateEndpoint("192.0.2.5:80", false, ownOf("192.0.2.5")); !errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("the gateway's own address must be refused, got %v", err)
	}
}

func TestNewRefusesAnEndpointThatBreaksThePolicy(t *testing.T) {
	_, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "169.254.169.254:80"}, Quorum: 1, Now: time.Now})
	if !errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("want ErrEndpointRefused, got %v", err)
	}
}

// GW2: IPv6 sources are keyed by /64, and the new-connection rate is bounded.
func TestIPv6SourcesInOnePrefixShareOneSourceBound(t *testing.T) {
	if sourceKey("[2001:db8:1:2::5]:4000") != sourceKey("[2001:db8:1:2:ffff::9]:5000") {
		t.Fatal("addresses in one /64 must share a source key")
	}
	if sourceKey("[2001:db8:1:2::5]:4000") == sourceKey("[2001:db8:1:3::5]:4000") {
		t.Fatal("addresses in different /64s must not share a source key")
	}
	if sourceKey("192.0.2.7:1") != "192.0.2.7" {
		t.Fatalf("IPv4 is keyed by its full address, got %q", sourceKey("192.0.2.7:1"))
	}
}

func TestNewConnectionRateIsBounded(t *testing.T) {
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:9"}, AllowLoopbackEndpoints: true,
		Quorum: 1, Now: time.Now, MaxNewPerSecond: 2, MaxConnsPerSource: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !g.admit("a") || !g.admit("b") {
		t.Fatal("the first two in the window must be admitted")
	}
	if g.admit("c") {
		t.Fatal("the third new connection in one second must be refused")
	}
	if g.Limited() != 1 {
		t.Fatalf("want 1 limited, got %d", g.Limited())
	}
}

// GW2: a route bound caps the route independently of the source bound.
func TestRouteBoundCapsAllSources(t *testing.T) {
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:9"}, AllowLoopbackEndpoints: true,
		Quorum: 1, Now: time.Now, MaxConnsPerRoute: 2, MaxConnsPerSource: 100, MaxNewPerSecond: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !g.admit("a") || !g.admit("b") {
		t.Fatal("two slots must be available")
	}
	if g.admit("c") {
		t.Fatal("the route bound must refuse a third connection from any source")
	}
}

// GW2: a connection that keeps moving bytes still ends at MaxLifetime.
func TestLifetimeBoundEndsAConnectionThatKeepsTalking(t *testing.T) {
	a := startReplica(t, "a")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := startGateway(t, Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: a.ln.Addr().String()}, AllowLoopbackEndpoints: true,
		AllowedObservers: []string{"obs-1"}, Quorum: 1, Now: clk.Now,
		IdleTimeout: 2 * time.Second, MaxLifetime: 300 * time.Millisecond,
	})
	observe(g, 1, true, 1, clk)
	c, err := net.Dial("tcp", g.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	r := bufio.NewReader(c)
	closed := false
	for time.Since(start) < 2*time.Second {
		fmt.Fprintf(c, "tick\n")
		if _, err := r.ReadString('\n'); err != nil {
			closed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !closed {
		t.Fatal("a connection past MaxLifetime must be closed even while it talks")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("closed after %v, want about the lifetime bound", time.Since(start))
	}
}

// GW4: only group leases and allowed observers are recorded.
func TestRecordRefusesOutsiderLeasesAndObservers(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:9"}, AllowLoopbackEndpoints: true,
		AllowedObservers: []string{"obs-1"}, Quorum: 1, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	dl := clk.Now().Add(10 * time.Second)
	if g.Record(replicaroute.Observation{Lease: 99, Observer: "obs-1", Sequence: 1, Healthy: true, Deadline: dl}) {
		t.Fatal("a lease outside the group must not be recorded")
	}
	if g.Record(replicaroute.Observation{Lease: 1, Observer: "mallory", Sequence: 1, Healthy: true, Deadline: dl}) {
		t.Fatal("an observer outside the allowed set must not be recorded")
	}
	if !g.Record(replicaroute.Observation{Lease: 1, Observer: "obs-1", Sequence: 1, Healthy: true, Deadline: dl}) {
		t.Fatal("an allowed observation of a group lease must be recorded")
	}
}

// GW4: with no allowed observers, nothing is routable.
func TestNoAllowedObserversMeansNothingIsRoutable(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, _ := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:9"}, AllowLoopbackEndpoints: true,
		Quorum: 1, Now: clk.Now})
	g.Record(replicaroute.Observation{Lease: 1, Observer: "obs-1", Sequence: 1, Healthy: true,
		Deadline: clk.Now().Add(time.Second)})
	if _, err := g.pick(); err == nil {
		t.Fatal("a route with no allowed observers must be unroutable")
	}
}

func TestRefusesAnIdleTimeoutThatWouldBreakTheWatcher(t *testing.T) {
	base := Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:9"}, AllowLoopbackEndpoints: true,
		Quorum: 1, Now: time.Now,
	}
	for _, d := range []time.Duration{-time.Second, -1, 1, 4, time.Millisecond} {
		cfg := base
		cfg.IdleTimeout = d
		if _, err := New(cfg); err == nil {
			t.Fatalf("idle timeout %v must be refused", d)
		}
	}
}

// failingListener fails its first n Accept calls, as a process out of file
// descriptors would, then accepts normally (GW3).
type failingListener struct {
	net.Listener
	mu sync.Mutex
	n  int
}

func (f *failingListener) Accept() (net.Conn, error) {
	f.mu.Lock()
	if f.n > 0 {
		f.n--
		f.mu.Unlock()
		return nil, errors.New("accept tcp: too many open files")
	}
	f.mu.Unlock()
	return f.Listener.Accept()
}

func TestAcceptErrorsDoNotStopTheGateway(t *testing.T) {
	a := startReplica(t, "a")
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, err := New(Config{NoOwnAddresses: true,
		Enabled: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: a.ln.Addr().String()}, AllowLoopbackEndpoints: true,
		AllowedObservers: []string{"obs-1"}, Quorum: 1, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	observe(g, 1, true, 1, clk)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &failingListener{Listener: inner, n: 3}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.serveOn(ctx, ln) }()
	defer cancel()

	// The first three accepts fail; the gateway must still serve the fourth.
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, err := roundTrip(t, ln.Addr(), "after-errors")
		if err == nil && got == "a:after-errors" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gateway did not recover from accept errors: %q %v", got, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("cancellation must return nil, got %v", err)
	}
}

// GW1c: the special-use ranges that the first filter let through are refused.
func TestEndpointPolicyRefusesSpecialUseRangesGW1c(t *testing.T) {
	for _, ep := range []string{
		"[64:ff9b::808:808]:443", // NAT64
		"[2002:c000:204::1]:443", // 6to4
		"[2001::1]:443",          // Teredo
		"[2001:db8::1]:443",      // documentation
		"[::1]:443",              // loopback
		"[::]:443",               // unspecified
		"192.0.2.1:443",          // TEST-NET-1
		"198.51.100.1:443",       // TEST-NET-2
		"203.0.113.1:443",        // TEST-NET-3
		"198.18.0.1:443",         // benchmarking
	} {
		if err := validateEndpoint(ep, false, OwnSet{}); !errors.Is(err, ErrEndpointRefused) {
			t.Errorf("%s must be refused, got %v", ep, err)
		}
	}
}

// GW2b: one source at its own rate cannot use up the total for others.
func TestOneSourceCannotShutOutAnotherGW2b(t *testing.T) {
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:9"}, AllowLoopbackEndpoints: true,
		Quorum: 1, Now: time.Now, MaxNewPerSecond: 5, MaxNewPerSecondPerSource: 2, MaxConnsPerSource: 100})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		g.admit("attacker") // refused after 2; those refusals must not use the total
	}
	if !g.admit("honest-1") || !g.admit("honest-2") {
		t.Fatal("another source must still be admitted while one source is over its own rate")
	}
}
