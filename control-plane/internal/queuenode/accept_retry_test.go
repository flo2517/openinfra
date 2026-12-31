package queuenode

import (
	"crypto/tls"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
)

// scriptedListener answers Accept from a script: script(n) is the n-th call, from 1.
type scriptedListener struct {
	calls  atomic.Int32
	script func(n int32) (net.Conn, error)
	closed chan struct{}
}

func (s *scriptedListener) Accept() (net.Conn, error) {
	n := s.calls.Add(1)
	return s.script(n)
}

func (s *scriptedListener) Close() error {
	select {
	case <-s.closed:
	default:
		close(s.closed)
	}
	return nil
}

func (s *scriptedListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// tooManyFiles is the error a process reports when it has no descriptors left to accept with.
var tooManyFiles = &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}

func waitFor(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not reached within %s", what, within)
		}
		time.Sleep(time.Millisecond)
	}
}

// A listener that fails three times and then accepts keeps serving: the loop retries after each failure.
func TestTheLimitListenerRetriesAfterAFailedAccept(t *testing.T) {
	closed := make(chan struct{})
	s := &scriptedListener{closed: closed, script: func(n int32) (net.Conn, error) {
		if n <= 3 {
			return nil, tooManyFiles
		}
		if n > 4 {
			// No further connection comes: the call waits, as a real listener does, until the listener is closed.
			<-closed
			return nil, net.ErrClosed
		}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		return server, nil
	}}
	l := newLimitListener(s, &tls.Config{CurvePreferences: pki.CurvePreferences()}, ConnLimits{})
	t.Cleanup(func() { _ = l.Close() })
	// The fifth call shows that the loop took the fourth one's connection and went on.
	waitFor(t, 2*time.Second, "the fifth accept, after three failures and a connection", func() bool { return s.calls.Load() >= 5 })
	select {
	case <-s.closed:
		t.Fatal("the listener was closed by a failed accept")
	default:
	}
}

// Close during the wait between two failed accepts ends the loop at once, not after the wait.
func TestCloseDuringTheAcceptWaitReturnsAtOnce(t *testing.T) {
	s := &scriptedListener{closed: make(chan struct{}), script: func(int32) (net.Conn, error) { return nil, tooManyFiles }}
	l := newLimitListener(s, &tls.Config{CurvePreferences: pki.CurvePreferences()}, ConnLimits{})
	// Eight failures in a row: the wait is then up to 640 ms, so a loop that did not wake would take that long.
	waitFor(t, 3*time.Second, "eight failed accepts", func() bool { return s.calls.Load() >= 8 })
	closedAt := time.Now()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.loopDone:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("the accept loop kept waiting after Close")
	}
	if took := time.Since(closedAt); took > 200*time.Millisecond {
		t.Fatalf("Close took %s to end the loop", took)
	}
}

// A listener that ends for good (closed under the node) is reported by Failed, and a stop by Close is not.
func TestAPermanentEndOfTheListenerIsReported(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	if err := f.node.listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-f.node.Failed():
		if err == nil {
			t.Fatal("the failure carries no error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a listener that ended for good was not reported")
	}
}
