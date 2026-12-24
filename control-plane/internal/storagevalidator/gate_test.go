package storagevalidator

import (
	"net"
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
