// Package gateway is the first slice of the public ingress gateway (ADR-069,
// issue #54). It is a loopback-only pass-through TCP proxy: it chooses one
// routable replica with replicaroute and copies bytes to that replica's
// endpoint. It never terminates TLS and never reads the stream.
//
// Scope and gates. This slice is off by default (Config.Enabled), listens on
// loopback only, and takes its replica endpoints and group from the caller. It
// does not read the chain, does not accept public traffic, and opens no port on
// a public interface. ADR-069 is Proposed, so the registry shape, the
// revocation bound, the rate limits and the metadata question are not decided
// here. Acceptance and the gates in ADR-056 §4 still apply before any use.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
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
	// The gateway forwards only to these addresses (ADR-069 §4).
	Endpoints map[uint64]string
	// Quorum, Now configure the health table (see replicaroute.Config).
	Quorum int
	Now    func() time.Time
	// DialTimeout bounds each backend dial. Zero means five seconds.
	DialTimeout time.Duration
	// IdleTimeout closes a proxied connection after this long with no bytes in
	// either direction. Zero means one minute.
	IdleTimeout time.Duration
	// MaxConns bounds open connections in total, MaxConnsPerSource per client
	// IP. With one route per gateway, the route bound equals MaxConns. Zero
	// means 256 and 16.
	MaxConns          int
	MaxConnsPerSource int
}

// Gateway serves one route on a loopback listener.
type Gateway struct {
	cfg   Config
	table *replicaroute.Table

	mu       sync.Mutex // guards the fields below: Record and Route run from different goroutines
	listener net.Listener
	refused  uint64 // connections closed because no replica was routable
	limited  uint64 // connections closed by a connection bound
	next     uint64 // round-robin cursor over routable replicas
	open     int
	perSrc   map[string]int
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
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxConnsPerSource == 0 {
		cfg.MaxConnsPerSource = 16
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, ErrNotLoopback
	}
	if len(cfg.Group) == 0 {
		return nil, errors.New("a route needs at least one replica")
	}
	for _, lease := range cfg.Group {
		if _, ok := cfg.Endpoints[lease]; !ok {
			return nil, fmt.Errorf("replica lease %d has no endpoint", lease)
		}
	}
	table, err := replicaroute.New(replicaroute.Config{Quorum: cfg.Quorum, Now: cfg.Now})
	if err != nil {
		return nil, err
	}
	return &Gateway{cfg: cfg, table: table, perSrc: make(map[string]int)}, nil
}

// Record passes a signed observation to the health table. The caller verifies
// observer signatures first (see replicaroute).
func (g *Gateway) Record(obs replicaroute.Observation) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.table.Record(obs)
}

// Refused reports how many connections were closed because no replica was
// routable.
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
// cancellation.
func (g *Gateway) Serve(ctx context.Context) error {
	if !g.cfg.Enabled {
		return ErrDisabled
	}
	ln, err := net.Listen("tcp", g.cfg.ListenAddr)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.listener = ln
	g.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go g.handle(conn)
	}
}

// admit reserves a connection slot for a client address. It refuses when the
// total or the per-source bound is reached.
func (g *Gateway) admit(src string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open >= g.cfg.MaxConns || g.perSrc[src] >= g.cfg.MaxConnsPerSource {
		g.limited++
		return false
	}
	g.open++
	g.perSrc[src]++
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
}

// handle proxies one client connection to a routable replica, or closes it.
// Each direction is copied independently, so a client that half-closes still
// receives the response. The idle timeout counts activity in either direction.
func (g *Gateway) handle(client net.Conn) {
	defer client.Close()

	src, _, err := net.SplitHostPort(client.RemoteAddr().String())
	if err != nil {
		src = client.RemoteAddr().String()
	}
	if !g.admit(src) {
		log.Printf("gateway: connection closed, connection bound reached")
		return
	}
	defer g.release(src)

	target, err := g.pick()
	if err != nil {
		g.mu.Lock()
		g.refused++
		g.mu.Unlock()
		log.Printf("gateway: connection closed, no routable replica: %v", err)
		return
	}
	backend, err := net.DialTimeout("tcp", target, g.cfg.DialTimeout)
	if err != nil {
		log.Printf("gateway: dial replica endpoint failed: %v", err)
		return
	}
	defer backend.Close()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	touch := func() { lastActive.Store(time.Now().UnixNano()) }

	stop := make(chan struct{})
	go g.watchIdle(&lastActive, stop, client, backend)

	done := make(chan struct{}, 2)
	go func() { g.pump(backend, client, touch); closeWrite(backend); done <- struct{}{} }()
	go func() { g.pump(client, backend, touch); closeWrite(client); done <- struct{}{} }()
	<-done
	<-done
	close(stop)
}

// pump copies src to dst until src ends or fails, reporting each transfer.
func (g *Gateway) pump(dst, src net.Conn, touch func()) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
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

// watchIdle closes both ends when neither direction has moved bytes for the
// idle timeout. It checks a few times per timeout period.
func (g *Gateway) watchIdle(lastActive *atomic.Int64, stop <-chan struct{}, client, backend net.Conn) {
	tick := time.NewTicker(g.cfg.IdleTimeout / 4)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			if time.Since(time.Unix(0, lastActive.Load())) > g.cfg.IdleTimeout {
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

// pick returns the endpoint of the next routable replica. New connections are
// spread round-robin over the routable replicas, in ascending lease order, so
// the choice is deterministic for the same inputs and call order. A connection
// stays on the replica it was given until it ends.
func (g *Gateway) pick() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	live, err := g.table.Route(g.cfg.Group)
	if err != nil {
		return "", err
	}
	lease := live[g.next%uint64(len(live))]
	g.next++
	return g.cfg.Endpoints[lease], nil
}
