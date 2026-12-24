package ingressrelay

import (
	"testing"
	"time"
)

// A line that expires closes its open connection and refuses new ones, with no removal sent.
func TestALineThatExpiresClosesItsConnectionsAndRefusesNewOnes(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	expires := time.Now().Unix() + 2
	l := h.line(1)
	l.Expires = expires
	if err := h.relay.SetLine(l); err != nil {
		t.Fatal(err)
	}
	open, err := h.dialAndHandshake(t, 1, "192.0.2.10:40001", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	echoRoundTrip(t, open, "before expiry")

	// The connection must close at the expiry, within a bound; nothing calls RemoveLine here.
	const bound = 2 * time.Second
	expiryAt := time.Unix(expires, 0)
	open.SetReadDeadline(expiryAt.Add(bound))
	buf := make([]byte, 1)
	_, readErr := open.Read(buf)
	closedAt := time.Now()
	if readErr == nil || isTimeout(readErr) {
		t.Fatalf("the open connection survived its line's expiry (read: %v)", readErr)
	}
	if closedAt.After(expiryAt.Add(bound)) {
		t.Fatalf("the connection closed at %v, after the expiry %v plus the bound %v", closedAt, expiryAt, bound)
	}

	// A new connection after the expiry gets no nonce, so it is refused.
	if fresh, err := h.dialAndHandshake(t, 1, "192.0.2.10:40001", 8080); err == nil {
		fresh.Close()
		t.Fatal("a new connection on an expired line was admitted")
	}
}
