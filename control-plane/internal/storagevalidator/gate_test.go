package storagevalidator

import (
	"net"
	"net/netip"
	"testing"
)

type addressed struct {
	net.Conn
	from net.Addr
}

func (a addressed) RemoteAddr() net.Addr { return a.from }
func (addressed) Close() error           { return nil }

type queued struct {
	net.Listener
	conns chan net.Conn
}

func (q queued) Accept() (net.Conn, error) {
	conn, ok := <-q.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return conn, nil
}

func TestPlacesAreKeptForSourcesSeenBefore(t *testing.T) {
	q := queued{conns: make(chan net.Conn, 16)}
	refused := 0
	g := newGate(q, 4, 4, func() { refused++ })
	from := func(host byte) net.Conn {
		return addressed{from: &net.TCPAddr{IP: net.IPv4(192, 0, 2, host), Port: 1000}}
	}
	// A node's source completes its handshake once.
	q.conns <- from(1)
	conn, err := g.Accept()
	if err != nil {
		t.Fatal(err)
	}
	node := conn.(*guest)
	g.admit(node, [32]byte{1})
	_ = node.Close()
	// Strangers take all the places open to them, one of four being kept.
	for host := byte(10); host < 13; host++ {
		q.conns <- from(host)
		if _, err := g.Accept(); err != nil {
			t.Fatal(err)
		}
	}
	q.conns <- from(13)
	q.conns <- from(1)
	conn, err = g.Accept()
	if err != nil || conn.RemoteAddr().String() != "192.0.2.1:1000" || refused != 1 {
		t.Fatalf("%v %v, %d refused", conn.RemoteAddr(), err, refused)
	}
}

func TestTheSourceSeenLongestAgoMakesRoom(t *testing.T) {
	g := newGate(nil, 8, 4, func() {})
	source := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
	}
	for i := range maxKnownSources {
		g.remember(source(i))
	}
	// Seen again, the first one is no longer the oldest.
	g.remember(source(0))
	g.remember(source(maxKnownSources))
	if _, known := g.known[source(1)]; known || len(g.known) != maxKnownSources {
		t.Fatalf("%d sources, the oldest kept: %v", len(g.known), known)
	}
	for _, kept := range []int{0, 2, maxKnownSources} {
		if _, known := g.known[source(kept)]; !known {
			t.Fatalf("source %d was dropped", kept)
		}
	}
}
