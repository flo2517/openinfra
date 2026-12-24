package ingressrelay

import (
	"testing"
	"time"
)

// revocationBound is how fast the relay itself must stop a removed line. The relay holds no expiry:
// the Agent sends the removal when a declaration ends, and ADR-069's bound (two finalized blocks plus
// one table refresh) is spent on the Agent's side before the removal arrives.
const revocationBound = time.Second

func TestARemovedLineStopsRoutingWithinTheBound(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	open, err := h.dialAndHandshake(t, 1, "192.0.2.10:40001", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	echoRoundTrip(t, open, "before")
	before := h.cont.received.Load()

	start := time.Now()
	h.relay.RemoveLine(1)
	open.SetReadDeadline(time.Now().Add(revocationBound))
	buf := make([]byte, 1)
	_, readErr := open.Read(buf)
	elapsed := time.Since(start)
	if readErr == nil || isTimeout(readErr) {
		t.Fatalf("the open connection survived the removal (read: %v, after %v)", readErr, elapsed)
	}
	if elapsed > revocationBound {
		t.Fatalf("the open connection closed after %v, over the bound of %v", elapsed, revocationBound)
	}

	// A new connection on the removed line gets no nonce, so it cannot open, and no byte reaches the container.
	fresh, err := h.dialAndHandshake(t, 1, "192.0.2.10:40001", 8080)
	if err == nil {
		fresh.Close()
		t.Fatal("a new connection on a removed line was admitted")
	}
	if h.cont.received.Load() != before {
		t.Fatalf("the container received %d bytes after the removal", h.cont.received.Load()-before)
	}
}
