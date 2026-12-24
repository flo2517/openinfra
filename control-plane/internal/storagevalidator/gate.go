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
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
)

const (
	// maxPending bounds the connections still in their handshake.
	maxPending = 1024
	// maxPendingPerSource bounds those of one IPv4 address or IPv6 /64.
	maxPendingPerSource = 4
	// handshakeTimeout is how long a connection has to prove who it is.
	handshakeTimeout = 3 * time.Second
)

// gate is the listener. A connection past a bound is closed at once, never left
// to wait.
type gate struct {
	net.Listener
	max, perSource int
	// full is called each time a connection is turned away for lack of room.
	full func()

	mu      sync.Mutex
	pending int
	sources map[netip.Prefix]int
	nodes   map[[32]byte]*guest
}

func newGate(inner net.Listener, max, perSource int, full func()) *gate {
	return &gate{Listener: inner, max: max, perSource: perSource, full: full,
		sources: map[netip.Prefix]int{}, nodes: map[[32]byte]*guest{}}
}

// guest is one accepted connection.
type guest struct {
	net.Conn
	gate    *gate
	source  netip.Prefix
	pending bool
	key     *[32]byte
}

// sourceOf is what a connection is counted against.
func sourceOf(address net.Addr) netip.Prefix {
	parsed, err := netip.ParseAddrPort(address.String())
	if err != nil {
		return netip.Prefix{}
	}
	ip := parsed.Addr().Unmap()
	bits := ip.BitLen()
	if ip.Is6() {
		bits = 64
	}
	prefix, err := ip.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return prefix
}

func (g *gate) Accept() (net.Conn, error) {
	for {
		conn, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		source := sourceOf(conn.RemoteAddr())
		g.mu.Lock()
		full := g.pending >= g.max
		if !full && g.sources[source] < g.perSource {
			g.pending++
			g.sources[source]++
			g.mu.Unlock()
			return &guest{Conn: conn, gate: g, source: source, pending: true}, nil
		}
		g.mu.Unlock()
		_ = conn.Close()
		if full {
			g.full()
		}
	}
}

// leave stops counting a connection as pending. g.mu is held.
func (g *gate) leave(c *guest) {
	if !c.pending {
		return
	}
	c.pending = false
	g.pending--
	if g.sources[c.source]--; g.sources[c.source] == 0 {
		delete(g.sources, c.source)
	}
}

// admit records that a connection holds a node's key. The newest connection of a
// node replaces the older one.
func (g *gate) admit(c *guest, key [32]byte) {
	g.mu.Lock()
	g.leave(c)
	older := g.nodes[key]
	g.nodes[key], c.key = c, &key
	g.mu.Unlock()
	if older != nil {
		_ = older.Close()
	}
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
