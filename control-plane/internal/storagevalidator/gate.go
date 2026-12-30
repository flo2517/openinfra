package storagevalidator

// What a listener open to anyone holds: connections that have not yet proved
// who they are, bounded in all and per source, and one connection for each node
// that has.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
)

const (
	// maxPending bounds the connections still in their handshake.
	maxPending = 1024
	// maxPendingPerSource bounds those of one IPv4 address or IPv6 /64.
	maxPendingPerSource = 4
	// maxKnownSources bounds the memory of the sources seen before.
	maxKnownSources = 4096
	// handshakeTimeout is how long a connection has to prove who it is.
	handshakeTimeout = 3 * time.Second
)

// gate is the listener. A connection past a bound is closed at once, never left
// to wait: the oldest one of its own source that has proved nothing, if there
// is one, or else the new one.
type gate struct {
	net.Listener
	max, perSource int
	// full is called each time a connection is turned away for lack of room.
	full func()

	mu      sync.Mutex
	pending int
	sources map[netip.Prefix]int
	// waiting are the pending connections of each narrowest source, oldest
	// first.
	waiting map[netip.Prefix][]*guest
	nodes   map[[32]byte]*guest
	// known are the sources that have completed a handshake before: a quarter
	// of the places is kept for them. Each has the admission that saw it last.
	known    map[netip.Prefix]uint64
	admitted uint64
}

func newGate(inner net.Listener, max, perSource int, full func()) *gate {
	return &gate{Listener: inner, max: max, perSource: perSource, full: full,
		sources: map[netip.Prefix]int{}, waiting: map[netip.Prefix][]*guest{},
		nodes: map[[32]byte]*guest{}, known: map[netip.Prefix]uint64{}}
}

// guest is one accepted connection.
type guest struct {
	net.Conn
	gate    *gate
	sources []netip.Prefix
	pending bool
	key     *[32]byte
}

// sourcesOf is what a connection is counted against: an IPv4 address, or an
// IPv6 /64 and the /56 and /48 around it, narrowest first.
func sourcesOf(address net.Addr) []netip.Prefix {
	parsed, err := netip.ParseAddrPort(address.String())
	if err != nil {
		return []netip.Prefix{{}}
	}
	ip := parsed.Addr().Unmap()
	widths := []int{ip.BitLen()}
	if ip.Is6() {
		widths = []int{64, 56, 48}
	}
	out := make([]netip.Prefix, 0, len(widths))
	for _, bits := range widths {
		prefix, err := ip.Prefix(bits)
		if err != nil {
			return []netip.Prefix{{}}
		}
		out = append(out, prefix)
	}
	return out
}

// roomFor says whether another connection of these sources may be held. Each
// wider prefix holds four times as many as the one inside it. g.mu is held.
func (g *gate) roomFor(sources []netip.Prefix) bool {
	bound := g.perSource
	for _, source := range sources {
		if g.sources[source] >= bound {
			return false
		}
		bound *= 4
	}
	return true
}

func (g *gate) Accept() (net.Conn, error) {
	for {
		conn, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		sources := sourcesOf(conn.RemoteAddr())
		g.mu.Lock()
		bound := g.max
		if _, seen := g.known[sources[0]]; !seen {
			bound -= g.max / 4
		}
		full := g.pending >= bound
		// A node that shares its address with a stranger is not kept out by
		// connections that say nothing: its own takes the oldest one's place.
		var evicted *guest
		if held := g.waiting[sources[0]]; (full || !g.roomFor(sources)) && len(held) > 0 {
			evicted = held[0]
			g.leave(evicted)
		}
		if evicted != nil || !full && g.roomFor(sources) {
			accepted := &guest{Conn: conn, gate: g, sources: sources, pending: true}
			g.pending++
			for _, source := range sources {
				g.sources[source]++
			}
			g.waiting[sources[0]] = append(g.waiting[sources[0]], accepted)
			g.mu.Unlock()
			if evicted != nil {
				_ = evicted.Conn.Close()
			}
			return accepted, nil
		}
		g.mu.Unlock()
		// The refusal is recorded before the close can be seen: a node that saw its
		// connection closed must find the refusal already counted.
		if full {
			g.full()
		}
		_ = conn.Close()
	}
}

// leave stops counting a connection as pending. g.mu is held.
func (g *gate) leave(c *guest) {
	if !c.pending {
		return
	}
	c.pending = false
	g.pending--
	for _, source := range c.sources {
		if g.sources[source]--; g.sources[source] == 0 {
			delete(g.sources, source)
		}
	}
	own := c.sources[0]
	if g.waiting[own] = slices.DeleteFunc(g.waiting[own], func(held *guest) bool { return held == c }); len(g.waiting[own]) == 0 {
		delete(g.waiting, own)
	}
}

// admit records that a connection holds a node's key. The newest connection of a
// node replaces the older one.
func (g *gate) admit(c *guest, key [32]byte) {
	g.mu.Lock()
	g.leave(c)
	// Only a key the registry lists reaches here, so strangers add nothing.
	g.remember(c.sources[0])
	older := g.nodes[key]
	g.nodes[key], c.key = c, &key
	g.mu.Unlock()
	if older != nil {
		_ = older.Close()
	}
}

// remember keeps a source as known, in place of the one seen longest ago when
// there is no room. g.mu is held.
func (g *gate) remember(source netip.Prefix) {
	if _, seen := g.known[source]; !seen && len(g.known) >= maxKnownSources {
		var oldest netip.Prefix
		at := g.admitted + 1
		for known, last := range g.known {
			if last < at {
				oldest, at = known, last
			}
		}
		delete(g.known, oldest)
	}
	g.admitted++
	g.known[source] = g.admitted
}

func (c *guest) Close() error {
	c.gate.mu.Lock()
	c.gate.leave(c)
	if c.key != nil && c.gate.nodes[*c.key] == c {
		delete(c.gate.nodes, *c.key)
	}
	c.gate.mu.Unlock()
	return c.Conn.Close()
}

// admitting admits a connection to the gate once its TLS handshake succeeds.
type admitting struct {
	credentials.TransportCredentials
}

func (a admitting) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := a.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	accepted, isGuest := raw.(*guest)
	secured, isTLS := info.(credentials.TLSInfo)
	if !isGuest || !isTLS || len(secured.State.PeerCertificates) == 0 {
		_ = conn.Close()
		return nil, nil, errors.New("storagevalidator: not a connection of this listener")
	}
	key, ok := secured.State.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		_ = conn.Close()
		return nil, nil, errors.New("storagevalidator: not an Ed25519 key")
	}
	accepted.gate.admit(accepted, [32]byte(key))
	return conn, info, nil
}

func (a admitting) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("storagevalidator: a server's credentials")
}

func (a admitting) Clone() credentials.TransportCredentials {
	return admitting{a.TransportCredentials.Clone()}
}
