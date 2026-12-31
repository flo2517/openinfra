// Package gateway is the first slice of the public ingress gateway (ADR-069,
// issue #54). It is a pass-through TCP proxy: it chooses one routable replica
// with replicaroute and copies bytes to that replica's endpoint. It never
// terminates TLS and never reads the stream. Confidentiality past the gateway
// holds only if the client uses TLS end to end with the tenant's workload.
//
// Scope and gates. The gateway is off by default (Config.Enabled) and refuses a
// non-loopback listen address, so nothing here opens a public port. Endpoints
// are literal addresses checked against a target policy (endpoints.go). The
// gateway still does not read the chain (see replicas.go for the interface),
// and public listening waits for the rest of ADR-069's gates.
package gateway

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

// ErrDisabled is returned by Serve when the gateway is not enabled. The default
// configuration is disabled.
var ErrDisabled = errors.New("gateway is disabled (ADR-069 slice 1 is off by default)")

// ErrUnknownGroup is returned when no replica group is recorded for a commitment.
var ErrUnknownGroup = errors.New("no replica group is recorded for this commitment")

// minIdleTimeout is the smallest idle timeout accepted. Below it the watcher's
// tick (IdleTimeout / 4) is too fine to be meaningful.
const minIdleTimeout = 10 * time.Millisecond

// ErrNotLoopback is returned when the listen address is not a loopback address.
var ErrNotLoopback = errors.New("gateway slice 1 listens on loopback only")

// Config configures one gateway with one route.
type Config struct {
	// Enabled must be true for Serve to run. The zero value refuses.
	Enabled bool
	// ListenAddr must be a loopback host:port, for example 127.0.0.1:0.
	ListenAddr string
	// Group is the replica group this route serves, as lease ids.
	Group []uint64
	// Endpoints maps each lease in Group to the address of its Agent endpoint.
	// Literal IPs only; see endpoints.go for what is refused.
	Endpoints map[uint64]string
	// GatewayAccount is the gateway's account, named in each opening (Amendment 5, section 3).
	GatewayAccount [32]byte
	// TransportKey signs each opening on a route with a container port. Without it those
	// routes are refused: nothing reaches a container without the signed opening.
	TransportKey ed25519.PrivateKey
	// AllowLoopbackEndpoints is the named development switch that lets an
	// endpoint be a loopback address. Tests use it; nothing else should.
	AllowLoopbackEndpoints bool
	// OwnAddresses lists the gateway's other addresses that no endpoint may be,
	// besides the interface addresses found automatically: single addresses and
	// ranges, IPv4 or IPv6, for example a public address behind NAT (GE5).
	OwnAddresses []string
	// NoOwnAddresses says explicitly that the gateway has no other address to
	// list. It must be set when OwnAddresses is empty, so forgetting the list is
	// an error at start-up, not a silent empty set. Both set is an error too.
	NoOwnAddresses bool
	// AllowedObservers names the observers whose health reports are accepted
	// (GW4). Empty means none: the route stays unroutable until a set is given.
	AllowedObservers []string
	// Quorum, Now configure the health table (see replicaroute.Config).
	Quorum int
	Now    func() time.Time
	// DialTimeout bounds each backend dial. Zero means five seconds.
	DialTimeout time.Duration
	// IdleTimeout closes a proxied connection after this long with no bytes in
	// either direction. Zero means one minute.
	IdleTimeout time.Duration
	// MaxLifetime closes any proxied connection after this long, whatever its
	// traffic (GW2). Zero means fifteen minutes.
	MaxLifetime time.Duration
	// MaxConns bounds open connections in total. MaxConnsPerRoute bounds them
	// for this route; with one route per gateway the two are the same. Zero
	// means 256 for both.
	MaxConns         int
	MaxConnsPerRoute int
	// MaxConnsPerSource bounds open connections per client source. IPv6 sources
	// are keyed by /64 (GW2). Zero means 16.
	MaxConnsPerSource int
	// MaxConnsPerWidePrefix bounds open connections per IPv6 /48, a wider cap
	// than the /64 source key, so one site cannot take the route with many
	// /64s. Zero means 64.
	MaxConnsPerWidePrefix int
	// MaxNewPerSecond bounds connections admitted per second in total, and
	// MaxNewPerSecondPerSource per client source (GW2b). Attempts refused by
	// the per-source bound do not count against the total, so one source
	// cannot use up the total for everyone. Zero means 50 and 10.
	MaxNewPerSecond          int
	MaxNewPerSecondPerSource int
}

// Gateway serves one route on a loopback listener.
type Gateway struct {
	// fromNew is true only for a Gateway built by New, which sets its limits (SN6).
	fromNew  bool
	cfg      Config
	table    *replicaroute.Table
	refusals *refusalLog
	panics   panicLog
	group    map[uint64]bool
	observer map[string]bool
	targets  map[uint64]Target // the route targets of the last publish, by lease

	mu       sync.Mutex // guards the fields below
	listener net.Listener
	refused  uint64 // connections closed because no replica was routable
	limited  uint64 // connections closed by a connection bound
	next     uint64 // round-robin cursor over routable replicas
	open     int
	perSrc   map[string]int
	perWide  map[string]int
	// live holds the proxied connections by lease, so a dropped lease closes what is open.
	live map[uint64]map[*proxied]struct{}
	// gen counts drops of each lease: a connection dialled before a drop is refused on track.
	gen      map[uint64]uint64
	winStart time.Time // start of the current one-second window (total)
	winCount int
	srcRate  map[string]*srcWindow
}

// New validates the configuration. It does not listen.
func New(cfg Config) (*Gateway, error) {
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = time.Minute
	}
	// A negative or tiny idle timeout would make the watcher's ticker
	// (IdleTimeout / 4) panic or spin, so refuse it rather than adjust it.
	if cfg.IdleTimeout < minIdleTimeout {
		return nil, fmt.Errorf("idle timeout %v is below the minimum %v", cfg.IdleTimeout, minIdleTimeout)
	}
	if cfg.MaxLifetime == 0 {
		cfg.MaxLifetime = 15 * time.Minute
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxConnsPerRoute == 0 {
		cfg.MaxConnsPerRoute = 256
	}
	if cfg.MaxConnsPerSource == 0 {
		cfg.MaxConnsPerSource = 16
	}
	if cfg.MaxNewPerSecond == 0 {
		cfg.MaxNewPerSecond = 50
	}
	if cfg.MaxConnsPerWidePrefix == 0 {
		cfg.MaxConnsPerWidePrefix = 64
	}
	if cfg.MaxNewPerSecondPerSource == 0 {
		cfg.MaxNewPerSecondPerSource = 10
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, ErrNotLoopback
	}
	// GC10: an empty group is allowed. The route builder fills the group from the chain
	// after start, and until then nothing is routable (refused, never open).
	own, err := buildOwn(cfg, readInterfaces)
	if err != nil {
		return nil, err
	}
	group := make(map[uint64]bool, len(cfg.Group))
	for _, lease := range cfg.Group {
		ep, ok := cfg.Endpoints[lease]
		if !ok {
			return nil, fmt.Errorf("replica lease %d has no endpoint", lease)
		}
		if err := validateEndpoint(ep, cfg.AllowLoopbackEndpoints, own); err != nil {
			return nil, fmt.Errorf("replica lease %d: %w", lease, err)
		}
		group[lease] = true
	}
	observers := make(map[string]bool, len(cfg.AllowedObservers))
	for _, o := range cfg.AllowedObservers {
		observers[o] = true
	}
	table, err := replicaroute.New(replicaroute.Config{Quorum: cfg.Quorum, Now: cfg.Now})
	if err != nil {
		return nil, err
	}
	return &Gateway{fromNew: true, cfg: cfg, table: table, refusals: newRefusalLog(cfg.Now), panics: panicLog{lines: newRefusalLog(nil)}, group: group, observer: observers,
		perSrc: make(map[string]int), perWide: make(map[string]int), srcRate: make(map[string]*srcWindow),
		live: make(map[uint64]map[*proxied]struct{}), gen: make(map[uint64]uint64)}, nil
}

// Record passes a signed observation to the health table. It refuses leases
// outside the group and observers outside the allowed set, and it drops expired
// entries so the table stays bounded (GW4). The caller verifies observer
// signatures first (see replicaroute).
func (g *Gateway) Record(obs replicaroute.Observation) bool {
	if !g.group[obs.Lease] || !g.observer[obs.Observer] {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.table.Prune()
	return g.table.Record(obs)
}

// Refused reports how many connections were closed because no replica was
// routable.
// SetRoutes replaces the group and endpoints the gateway routes to. Every
// endpoint passes the same address policy as at start-up. A refused endpoint
// leaves the previous routes in place and returns the error, so a bad view
// cannot widen the routes.
func (g *Gateway) SetRoutes(group []uint64, endpoints map[uint64]string) error {
	targets := make(map[uint64]Target, len(endpoints))
	for lease, ep := range endpoints {
		targets[lease] = Target{Endpoint: ep}
	}
	return g.SetRouteTargets(group, targets)
}

// SetRouteTargets is SetRoutes with each lease's full target. A target with a container port
// is reached through its signed opening (Amendment 5, section 3); a target without one is dialled
// as before. The endpoint of each target passes the address policy, and the set is replaced as one.
func (g *Gateway) SetRouteTargets(group []uint64, targets map[uint64]Target) error {
	own, err := buildOwn(g.cfg, readInterfaces)
	if err != nil {
		return err
	}
	for lease, t := range targets {
		if err := validateEndpoint(t.Endpoint, g.cfg.AllowLoopbackEndpoints, own); err != nil {
			return fmt.Errorf("lease %d: %w", lease, err)
		}
	}
	g.mu.Lock()
	g.group = make(map[uint64]bool, len(group))
	for _, l := range group {
		g.group[l] = true
	}
	g.cfg.Group = append([]uint64(nil), group...)
	g.cfg.Endpoints = make(map[uint64]string, len(targets))
	g.targets = make(map[uint64]Target, len(targets))
	for lease, t := range targets {
		g.cfg.Endpoints[lease] = t.Endpoint
		g.targets[lease] = t
	}
	// A lease that left the group, or whose address changed, closes the connections that carry the old
	// route, and a drop is counted so a connection still being dialled is refused.
	for lease := range g.live {
		if _, ok := g.cfg.Endpoints[lease]; !ok || !g.group[lease] {
			g.gen[lease]++
		}
	}
	for lease, ep := range g.cfg.Endpoints {
		if old, ok := g.oldEndpoint(lease); ok && old != ep {
			g.gen[lease]++
		}
	}
	g.mu.Unlock()
	g.closeStale()
	return nil
}

// oldEndpoint returns the endpoint of a lease's open connections, if it has any; called with g.mu held.
func (g *Gateway) oldEndpoint(lease uint64) (string, bool) {
	for pc := range g.live[lease] {
		return pc.endpoint, true
	}
	return "", false
}

// closeStale closes every open connection whose lease is gone, or whose address is no longer the one it dialled.
func (g *Gateway) closeStale() {
	g.mu.Lock()
	var conns []*proxied
	for lease, set := range g.live {
		ep, ok := g.cfg.Endpoints[lease]
		for pc := range set {
			if !ok || !g.group[lease] || ep != pc.endpoint {
				conns = append(conns, pc)
			}
		}
	}
	g.mu.Unlock()
	for _, pc := range conns {
		_ = pc.client.Close()
		_ = pc.backend.Close()
	}
}

// proxied is one client connection proxied to a replica of a lease.
type proxied struct {
	lease    uint64
	endpoint string // the address it dialled
	client   net.Conn
	backend  net.Conn
}

// track records a proxied connection under its lease. It refuses (ok false) when the lease was dropped or its
// address changed since the replica was picked, so a connection dialled across a drop is never kept.
func (g *Gateway) track(lease, gen uint64, endpoint string, client, backend net.Conn) (*proxied, bool) {
	pc := &proxied{lease: lease, endpoint: endpoint, client: client, backend: backend}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.gen[lease] != gen || g.cfg.Endpoints[lease] != endpoint || !g.group[lease] {
		return nil, false
	}
	if g.live[lease] == nil {
		g.live[lease] = make(map[*proxied]struct{})
	}
	g.live[lease][pc] = struct{}{}
	return pc, true
}

func (g *Gateway) untrack(pc *proxied) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if set := g.live[pc.lease]; set != nil {
		delete(set, pc)
		if len(set) == 0 {
			delete(g.live, pc.lease)
		}
	}
}

// closeLease closes every connection the lease carries, at once. Both ends are closed, so the
// pumps and the watcher of each connection end at their next read or write.
func (g *Gateway) closeLease(lease uint64) {
	g.mu.Lock()
	var conns []*proxied
	for pc := range g.live[lease] {
		conns = append(conns, pc)
	}
	g.mu.Unlock()
	for _, pc := range conns {
		_ = pc.client.Close()
		_ = pc.backend.Close()
	}
}

// Forget drops all observations of a lease, so it stops routing at once, and closes the connections it
// carries.
func (g *Gateway) Forget(lease uint64) int {
	// The table is written under the gateway's lock, as Record and every route read hold it.
	g.mu.Lock()
	n := g.table.Forget(lease)
	g.gen[lease]++
	g.mu.Unlock()
	g.closeLease(lease)
	return n
}

func (g *Gateway) Refused() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refused
}

// Limited reports how many connections were closed by a connection bound.
func (g *Gateway) Limited() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.limited
}

// Addr returns the bound listen address once Serve has started.
func (g *Gateway) Addr() net.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.listener == nil {
		return nil
	}
	return g.listener.Addr()
}

// Serve listens and proxies until ctx is cancelled. It returns nil on
// cancellation. Accept errors are retried with a back-off, so a flood that
// exhausts file descriptors does not take the gateway down (GW3).
func (g *Gateway) Serve(ctx context.Context) error {
	if !g.cfg.Enabled {
		return ErrDisabled
	}
	ln, err := net.Listen("tcp", g.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return g.serveOn(ctx, ln)
}

// serveOn runs the accept loop on an existing listener. It is split out so the
// back-off can be tested with a listener that fails on purpose (GW3).
func (g *Gateway) serveOn(ctx context.Context, ln net.Listener) error {
	g.mu.Lock()
	g.listener = ln
	g.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			log.Printf("gateway: accept failed, retrying in %v: %v", backoff, err)
			time.Sleep(backoff)
			if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			continue
		}
		backoff = 5 * time.Millisecond
		go g.handleSafely(conn)
	}
}

// sourceKey keys a client by address; IPv6 by its /64, so one customer cannot
// take every slot with addresses from one prefix (GW2).
func sourceKey(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// srcWindow is one source's new-connection count in its current second.
type srcWindow struct {
	start time.Time
	count int
}

// wideKey is the IPv6 /48 of a source key, or the IPv4 address itself.
func wideKey(src string) string {
	host := strings.TrimSuffix(src, "/64") // sourceKey marks IPv6 as its /64
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return src
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

// admit reserves a connection slot for a client source. It refuses when a
// bound is reached: the total, the route, the source's open connections, the
// total new-connection rate, or the source's own new-connection rate. An
// attempt refused by the source's rate counts only against that source.
func (g *Gateway) admit(src string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()

	w := g.srcRate[src]
	if w == nil || now.Sub(w.start) >= time.Second {
		if len(g.srcRate) > 10000 {
			g.srcRate = make(map[string]*srcWindow) // bounded memory; a reset only loosens the per-source count for one second
		}
		w = &srcWindow{start: now}
		g.srcRate[src] = w
	}
	w.count++
	if w.count > g.cfg.MaxNewPerSecondPerSource {
		g.limited++
		return false
	}

	if now.Sub(g.winStart) >= time.Second {
		g.winStart = now
		g.winCount = 0
	}
	if g.open >= g.cfg.MaxConns || g.open >= g.cfg.MaxConnsPerRoute ||
		g.perSrc[src] >= g.cfg.MaxConnsPerSource || g.winCount >= g.cfg.MaxNewPerSecond ||
		g.perWide[wideKey(src)] >= g.cfg.MaxConnsPerWidePrefix {
		g.limited++
		return false
	}
	g.winCount++
	g.open++
	g.perSrc[src]++
	g.perWide[wideKey(src)]++
	return true
}

func (g *Gateway) release(src string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open--
	g.perSrc[src]--
	if g.perSrc[src] == 0 {
		delete(g.perSrc, src)
	}
	g.perWide[wideKey(src)]--
	if g.perWide[wideKey(src)] == 0 {
		delete(g.perWide, wideKey(src))
	}
}

// handleSafely runs one connection. A panic in it ends that connection only.
func (g *Gateway) handleSafely(client net.Conn) {
	defer g.panics.contain(client)
	g.handle(client)
}

// MaxConns is how many connections the gateway may hold open.
func (g *Gateway) MaxConns() int { return g.cfg.MaxConns }

// handle proxies one client connection to a routable replica, or closes it.
// Each direction is copied independently, so a client that half-closes still
// receives the response. The idle timeout counts activity in either direction,
// and the lifetime bound ends any connection whatever its traffic.
func (g *Gateway) handle(client net.Conn) {
	defer client.Close()

	src := sourceKey(client.RemoteAddr().String())
	if !g.admit(src) {
		return // counted in limited; no per-connection log, so a flood cannot flood the log
	}
	defer g.release(src)

	lease, target, gen, err := g.pickTarget()
	if err != nil {
		g.mu.Lock()
		g.refused++
		g.mu.Unlock()
		g.refusals.Logf("no-replica", "gateway: connection closed, no routable replica: %v", err)
		return
	}
	own, err := buildOwn(g.cfg, readInterfaces)
	if err != nil {
		log.Printf("gateway: connection refused, own addresses unknown: %v", err)
		return
	}
	dialer := net.Dialer{Timeout: g.cfg.DialTimeout, Control: dialControl(g.cfg.AllowLoopbackEndpoints, own)}
	backend, err := dialer.Dial("tcp", target.Endpoint)
	if err != nil {
		g.refusals.Logf("dial", "gateway: dial replica endpoint failed: %v", err)
		return
	}
	defer backend.Close()
	// The track comes before the opening, so a revocation during the opening cuts the connection too.
	pc, ok := g.track(lease, gen, target.Endpoint, client, backend)
	if !ok {
		g.refusals.Logf("lease-changed", "gateway: connection closed, its lease changed while it was dialled")
		return
	}
	defer g.untrack(pc)
	// A route with a container port is reached only through its signed opening, before any
	// byte of the visitor's is forwarded (Amendment 5, section 3).
	if target.ContainerPort != 0 {
		if err := performOpening(backend, g.cfg.TransportKey, g.cfg.GatewayAccount, target.Genesis, lease, target); err != nil {
			g.refusals.Logf("opening-failed", "gateway: lease %d: the opening to the Agent failed: %v", lease, err)
			return
		}
	}

	g.splice(client, backend, &g.panics)
}

// splice copies both ways until each side ends, using the gateway's idle and lifetime limits. A
// panic in one of its goroutines closes both ends, so the others end too.
func (g *Gateway) splice(client, backend net.Conn, panics *panicLog) {
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	touch := func() { lastActive.Store(time.Now().UnixNano()) }

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer panics.contain(client, backend)
		g.watch(&lastActive, stop, client, backend)
	}()

	done := make(chan struct{}, 2)
	copyTo := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		defer panics.contain(client, backend)
		g.pump(dst, src, touch)
		closeWrite(dst)
	}
	go copyTo(backend, client)
	go copyTo(client, backend)
	<-done
	<-done
}

// pump copies src to dst until src ends or fails. Writes are bounded by the
// idle timeout, so a peer that never reads cannot hold the pump forever.
func (g *Gateway) pump(dst, src net.Conn, touch func()) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(g.cfg.IdleTimeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			touch()
		}
		if err != nil {
			return
		}
	}
}

// watch closes both ends when neither direction has moved bytes for the idle
// timeout, or when the connection outlives MaxLifetime.
func (g *Gateway) watch(lastActive *atomic.Int64, stop <-chan struct{}, client, backend net.Conn) {
	started := time.Now()
	tick := time.NewTicker(g.cfg.IdleTimeout / 4)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			idle := time.Since(time.Unix(0, lastActive.Load())) > g.cfg.IdleTimeout
			if idle || time.Since(started) > g.cfg.MaxLifetime {
				_ = client.Close()
				_ = backend.Close()
				return
			}
		}
	}
}

// closeWrite signals end-of-stream to the peer when the connection supports it.
func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// pick returns the endpoint of the next routable lease. New connections are
// spread round-robin over the routable replicas, in ascending lease order, so
// the choice is deterministic for the same inputs and call order. It is the
// test-facing form of pickTarget.
func (g *Gateway) pick() (string, error) {
	_, ep, _, err := g.pickLease()
	return ep, err
}

// pickLease returns the lease, its endpoint and the lease's drop count at the time of the pick.
func (g *Gateway) pickLease() (uint64, string, uint64, error) {
	lease, t, gen, err := g.pickTarget()
	return lease, t.Endpoint, gen, err
}

// pickTarget returns the next routable lease, its full target and its drop count.
func (g *Gateway) pickTarget() (uint64, Target, uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	live, err := g.table.Route(g.cfg.Group)
	if err != nil {
		return 0, Target{}, 0, err
	}
	lease := live[g.next%uint64(len(live))]
	g.next++
	t, ok := g.targets[lease]
	if !ok {
		t = Target{Endpoint: g.cfg.Endpoints[lease]}
	}
	return lease, t, g.gen[lease], nil
}

// LiveLeases returns the leases this gateway routes now: proven by a passing observation and
// inside the group's freshness rules. It is read under the gateway's lock.
func (g *Gateway) LiveLeases() []uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	live, err := g.table.Route(g.cfg.Group)
	if err != nil {
		return nil
	}
	return live
}

// pickOwnAmong returns the next routable lease of cands on this gateway: a lease the gateway
// routes now, among the name's proven leases. The own-domain gateway holds only own leases.
func (g *Gateway) pickOwnAmong(cands []uint64) (uint64, Target, uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	live, err := g.table.Route(g.cfg.Group)
	if err != nil {
		return 0, Target{}, 0, err
	}
	want := map[uint64]bool{}
	for _, c := range cands {
		want[c] = true
	}
	var mine []uint64
	for _, l := range live {
		if want[l] {
			mine = append(mine, l)
		}
	}
	if len(mine) == 0 {
		return 0, Target{}, 0, replicaroute.ErrNoRoutableReplica
	}
	lease := mine[g.next%uint64(len(mine))]
	g.next++
	t, ok := g.targets[lease]
	if !ok {
		t = Target{Endpoint: g.cfg.Endpoints[lease]}
	}
	return lease, t, g.gen[lease], nil
}
