package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeOwnRoutes answers the live proven leases of each own-domain name.
type fakeOwnRoutes struct {
	mu     sync.Mutex
	by     map[string][]uint64
	expiry uint64
	head   uint64
}

func (f *fakeOwnRoutes) ServeAll(name string) []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.by[name]...)
}

func (f *fakeOwnRoutes) set(name string, leases ...uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.by == nil {
		f.by = map[string][]uint64{}
	}
	f.by[name] = leases
}

// ownSNIGateway is a group gateway with the given leases as own targets, one replica each.
func ownSNIGateway(t *testing.T, clk *clock, reps map[uint64]*sniReplica) *Gateway {
	t.Helper()
	endpoints := map[uint64]string{}
	var group []uint64
	for l, r := range reps {
		endpoints[l] = r.ln.Addr().String()
		group = append(group, l)
	}
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0",
		Group: group, Endpoints: endpoints, Quorum: 1, Now: clk.Now,
		AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"}})
	if err != nil {
		t.Fatal(err)
	}
	targets := map[uint64]Target{}
	for l := range reps {
		observe(g, l, true, 1, clk)
		targets[l] = Target{Endpoint: endpoints[l]}
	}
	if err := g.SetRouteTargets(group, targets); err != nil {
		t.Fatal(err)
	}
	return g
}

// An own name with no live proven lease is refused like an unknown name.
func TestOwnNameWithNoProvenLeaseIsRefused(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	r := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: r})); err != nil {
		t.Fatal(err)
	}
	got, err := sniSend(t, l.Addr(), clientHelloFor("x.example.test"))
	if err == nil {
		t.Fatalf("a name with no proven lease got an answer: %q", got)
	}
}

// A name is routed only to its own proven lease, never to a replica of another name.
func TestOwnNameReachesItsProvenLease(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	b := startSNIReplica(t, "b")
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	own.set("x.example.test", 1)
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: a, 2: b})); err != nil {
		t.Fatal(err)
	}
	raw := clientHelloFor("x.example.test")
	got, err := sniSend(t, l.Addr(), raw)
	if err != nil || got != "a:"+string(raw[:5]) {
		t.Fatalf("own name: got %q, %v; want lease 1's replica only", got, err)
	}
}

// Replicas of one name are used in turn, so a second connection reaches the second lease.
func TestOwnNameReplicasAreUsedInTurn(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	b := startSNIReplica(t, "b")
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	own.set("x.example.test", 1, 2)
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: a, 2: b})); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		got, err := sniSend(t, l.Addr(), clientHelloFor("x.example.test"))
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		seen[got[:1]] = true
	}
	if !seen["a"] || !seen["b"] {
		t.Fatalf("replicas used: %v; want both a and b", seen)
	}
}

// A revoked lease's open connection is closed at once, and a new hello for the name
// is refused once no proven lease is left.
func TestOwnLeaseCutClosesItsConnectionAndRefusesTheName(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	own.set("x.example.test", 1)
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: a})); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	raw := clientHelloFor("x.example.test")
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := io.ReadAtLeast(c, buf, 1); err != nil || string(buf[:n]) != "a:"+string(raw[:5]) {
		t.Fatalf("live own connection: got %q, %v", buf[:n], err)
	}

	own.set("x.example.test") // the table no longer serves the lease
	if closed := l.CutLease("x.example.test", 1); closed != 1 {
		t.Fatalf("CutLease closed %d connections; want 1", closed)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("the revoked lease's connection is still open")
	}
	if got, err := sniSend(t, l.Addr(), clientHelloFor("x.example.test")); err == nil {
		t.Fatalf("the name with no lease left got an answer: %q", got)
	}
}

// Own routes are only as live as the table says: a lease the table no longer serves
// is not picked, even while the gateway still holds its target.
func TestAnOwnLeaseTheTableNoLongerServesIsNotPicked(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: a})); err != nil {
		t.Fatal(err)
	}
	if got, err := sniSend(t, l.Addr(), clientHelloFor("x.example.test")); err == nil {
		t.Fatalf("a name the table does not serve got an answer: %q (replica hits %d)", got, a.hits.Load())
	}
	if a.hits.Load() != 0 {
		t.Fatal("the replica was dialled for a name the table does not serve")
	}
}

// OwnDeclaration gives a fixed digest and expiry; the fake targets carry no container port, so the port check passes.
// Zero means the default: the declaration runs far past the head, and the head is block 1000.
func (f *fakeOwnRoutes) OwnDeclaration(string, uint64) ([32]byte, uint16, uint64, bool) {
	e := f.expiry
	if e == 0 {
		e = ^uint64(0)
	}
	return [32]byte{1}, 0, e, true
}

// PreviousDigest is none: the fake keeps no renewal.
func (f *fakeOwnRoutes) PreviousDigest(string, uint64) ([32]byte, uint64, bool) {
	return [32]byte{}, 0, false
}

// OwnAccount is the lease number as an account: each fake lease has its own customer.
func (f *fakeOwnRoutes) OwnAccount(_ string, lease uint64) ([32]byte, bool) {
	return [32]byte{byte(lease)}, true
}

// HeadNumber is the fake chain's finalized block.
func (f *fakeOwnRoutes) HeadNumber() uint64 {
	if f.head == 0 {
		return 1000
	}
	return f.head
}

// A declaration whose expiry block is at or before the head opens nothing: the route is
// closed from that block, even while the lease is still live.
func TestAnExpiredDeclarationOpensNothing(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{expiry: 1000, head: 1000}
	own.set("x.example.test", 1)
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: a})); err != nil {
		t.Fatal(err)
	}
	if got, err := sniSend(t, l.Addr(), clientHelloFor("x.example.test")); err == nil {
		t.Fatalf("an expired declaration got an answer: %q", got)
	}
	if a.hits.Load() != 0 {
		t.Fatal("the replica was dialled for an expired declaration")
	}
}

// A lease that cannot be dialled does not cut a visitor off from the name's other lease.
// Every visitor reaches the live lease, whichever one the round-robin picks first.
func TestOwnNameReachesItsLiveLeaseWhenAnotherIsUnreachable(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	dead := startSNIReplica(t, "dead")
	dead.ln.Close()
	live := startSNIReplica(t, "live")
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	own.set("x.example.test", 1, 2)
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: dead, 2: live})); err != nil {
		t.Fatal(err)
	}
	raw := clientHelloFor("x.example.test")
	for i := 0; i < 4; i++ {
		got, err := sniSend(t, l.Addr(), raw)
		if err != nil || got != "live:"+string(raw[:5]) {
			t.Fatalf("visitor %d: got %q, %v; want the live lease's replica", i, got, err)
		}
	}
}

// A lease that accepts the connection and never answers the opening ends at the visitor's
// budget, not at the opening's own accept window, so the next lease can be tried in time.
func TestAnOpeningThatNeverAnswersEndsAtTheBudget(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	gw := ownSNIGateway(t, clk, map[uint64]*sniReplica{1: {ln: silent}})
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gw.cfg.TransportKey = priv
	client, peer := net.Pipe()
	t.Cleanup(func() { client.Close(); peer.Close() })
	target := Target{Endpoint: silent.Addr().String(), ContainerPort: 8080, Digest: [32]byte{1}}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	start := time.Now()
	_, _, refused, err := dialOpened(gw, dialer, client, 1, 0, target, time.Now().Add(300*time.Millisecond))
	if err == nil || !refused {
		t.Fatalf("a silent opening: err %v, refused %v; want a refused opening", err, refused)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the silent opening took %v; the budget was 300ms", took)
	}
}

// renewedRoutes is a renewed name: its silent lease carries a container port, so the opening is sent
// to it and waits, and it has a previous digest the listener would dial once more.
type renewedRoutes struct {
	fakeOwnRoutes
	silent uint64
}

func (r *renewedRoutes) OwnDeclaration(_ string, lease uint64) ([32]byte, uint16, uint64, bool) {
	if lease == r.silent {
		return [32]byte{1}, 8443, ^uint64(0), true
	}
	return [32]byte{1}, 0, ^uint64(0), true
}

func (r *renewedRoutes) PreviousDigest(_ string, lease uint64) ([32]byte, uint64, bool) {
	if lease == r.silent {
		return [32]byte{2}, ^uint64(0), true
	}
	return [32]byte{}, 0, false
}

// A renewed name whose silent lease comes first: the visitor is served by the live lease within its
// budget. The silent lease's previous digest must not wait on the same silence again. Through the
// listener's handle, with the silent lease's opening really sent.
func TestRenewedNameWithASilentLeaseReachesTheLiveLease(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	live := startSNIReplica(t, "live")
	gw := ownSNIGateway(t, clk, map[uint64]*sniReplica{1: {ln: silent}, 2: live})
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gw.cfg.TransportKey = priv
	gw.targets[1] = Target{Endpoint: silent.Addr().String(), ContainerPort: 8443}

	l := startSNI(t, SNIConfig{})
	own := &renewedRoutes{silent: 1}
	own.set("x.example.test", 1, 2)
	if err := l.SetOwnRoutes(own, gw); err != nil {
		t.Fatal(err)
	}
	// Lease 1 is picked first: the round-robin starts at the lowest lease.
	raw := clientHelloFor("x.example.test")
	c, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The visitor waits for the gateway's whole budget and the silent lease's opening, so the client
	// allows more than sniSend's two seconds.
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := io.ReadAtLeast(c, buf, 1)
	if got := string(buf[:n]); err != nil || got != "live:"+string(raw[:5]) {
		t.Fatalf("the visitor of a renewed name with a silent lease: got %q, %v; want the live lease's replica", got, err)
	}
}
