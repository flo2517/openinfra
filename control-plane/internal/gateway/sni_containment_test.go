package gateway

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// panicConn panics when its address or its bytes are read: a stand-in for a bug in one connection.
type panicConn struct {
	net.Conn
	at     string
	closed atomic.Bool
}

func (c *panicConn) RemoteAddr() net.Addr {
	if c.at == "address" {
		panic("a bug in one connection")
	}
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}
}

func (c *panicConn) Read([]byte) (int, error) { panic("a bug in one connection") }

func (c *panicConn) SetReadDeadline(time.Time) error { return nil }

func (c *panicConn) Close() error {
	c.closed.Store(true)
	return nil
}

// A panic in one connection is stopped, counted and written to the log, and its hello's place is given back.
func TestAPanicInOneConnectionEndsOnlyThatConnection(t *testing.T) {
	var lines bytes.Buffer
	log.SetOutput(&lines)
	defer log.SetOutput(os.Stderr)
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	c := &panicConn{at: "address"}
	l.handleSafely(c) // must return: the panic stops here, not the process
	h := &panicConn{at: "read"}
	l.handleSafely(h)
	if !c.closed.Load() || !h.closed.Load() {
		t.Fatal("a connection that panicked was not closed")
	}
	if got := l.Panics(); got != 2 {
		t.Fatalf("panics counted = %d, want 2", got)
	}
	if l.hellos != 0 || len(l.helloQ) != 0 || len(l.hellosBySrc) != 0 {
		t.Fatalf("the hello's place was not given back: %d", l.hellos)
	}
	if !strings.Contains(lines.String(), "a bug in one connection") || !strings.Contains(lines.String(), "sni_containment_test.go") {
		t.Fatalf("the log must say what happened and where:\n%s", lines.String())
	}
	if n := strings.Count(lines.String(), "ALERT"); n != 1 {
		t.Fatalf("%d lines in one minute, want 1", n)
	}
}

// The plain listener's connections, and the goroutines that copy the bytes, are contained too.
func TestAPanicWhileCopyingEndsOnlyThatConnection(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	g := &Gateway{cfg: Config{IdleTimeout: time.Minute, MaxLifetime: time.Minute}, panics: panicLog{lines: newRefusalLog(nil)}}
	g.handleSafely(&panicConn{at: "address"})
	if got := g.panics.count.Load(); got != 1 {
		t.Fatalf("panics counted = %d, want 1", got)
	}
	client, backend := &panicConn{at: "read"}, &panicConn{at: "read"}
	ended := make(chan struct{})
	go func() { g.splice(client, backend, &g.panics); close(ended) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection did not end after a panic in its copy")
	}
	if got := g.panics.count.Load(); got != 3 {
		t.Fatalf("panics counted = %d, want 3", got)
	}
	if !client.closed.Load() || !backend.closed.Load() {
		t.Fatal("both ends must be closed")
	}
}

func TestTheListenerRefusesAnOpenFileLimitBelowItsConnections(t *testing.T) {
	cfg := SNIConfig{MaxConns: 256, MaxHellos: 128, OtherConns: 256}
	need := uint64(2*256 + 2*256 + 128 + 2*intakeMaxConns + openFilesMargin)
	if err := checkOpenFiles(need, cfg); err != nil {
		t.Fatalf("a limit of %d holds the listener's connections: %v", need, err)
	}
	if err := checkOpenFiles(need-1, cfg); !errors.Is(err, ErrOpenFileLimit) {
		t.Fatalf("a limit of %d: got %v, want ErrOpenFileLimit", need-1, err)
	}
	// The customers' intakes and routes count too, each intake with its listener.
	cfg.CustomerIntakes, cfg.Mailboxes = MaxCustomers, 3
	more := need + MaxCustomers*(customerMaxConns+1+8*(3+1))
	if err := checkOpenFiles(more, cfg); err != nil {
		t.Fatalf("a limit of %d holds the customers' intakes too: %v", more, err)
	}
	if err := checkOpenFiles(more-1, cfg); !errors.Is(err, ErrOpenFileLimit) {
		t.Fatalf("a limit of %d: got %v, want ErrOpenFileLimit", more-1, err)
	}
}
