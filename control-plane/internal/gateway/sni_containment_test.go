package gateway

import (
	"errors"
	"net"
	"testing"
)

// panicConn panics when its address is read: a stand-in for a bug in one connection.
type panicConn struct {
	net.Conn
	closed bool
}

func (c *panicConn) RemoteAddr() net.Addr { panic("a bug in one connection") }

func (c *panicConn) Close() error {
	c.closed = true
	return nil
}

func TestAPanicInOneConnectionEndsOnlyThatConnection(t *testing.T) {
	l := &SNIListener{}
	c := &panicConn{}
	l.handleSafely(c) // must return: the panic stops here, not the process
	if !c.closed {
		t.Fatal("the connection that panicked was not closed")
	}
	if got := l.Panics(); got != 1 {
		t.Fatalf("panics counted = %d, want 1", got)
	}
}

func TestTheListenerRefusesAnOpenFileLimitBelowItsConnections(t *testing.T) {
	cfg := SNIConfig{MaxConns: 256, MaxHellos: 128}
	need := uint64(2*256 + 128 + openFilesMargin)
	if err := checkOpenFiles(need, cfg); err != nil {
		t.Fatalf("a limit of %d holds the listener's connections: %v", need, err)
	}
	if err := checkOpenFiles(need-1, cfg); !errors.Is(err, ErrOpenFileLimit) {
		t.Fatalf("a limit of %d: got %v, want ErrOpenFileLimit", need-1, err)
	}
}
