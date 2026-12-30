package ingressrelay

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

// twoPorts is a relay with lease 1 on the harness's port and lease 2 on a port of its own.
func twoPorts(t *testing.T, h *harness) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go h.relay.Serve(context.Background(), ln)
	two := h.line(2)
	two.HostPort = ln.Addr().String()
	if err := h.relay.SetLine(two); err != nil {
		t.Fatal(err)
	}
	return ln.Addr().String()
}

// silent opens n connections to addr from source and says nothing on them.
func silent(t *testing.T, source, addr string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		c, err := d.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
}

// Openings that wait on one lease's port take no place from another lease's port, whether they come
// from many addresses or from the one address a gateway serves both leases from.
func TestOpeningsWaitingOnOnePortDoNotCloseAnother(t *testing.T) {
	for name, sources := range map[string]int{"the same address": 1, "every place, from many addresses": 8} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, allow{ok: true})
			second := twoPorts(t, h)
			for i := 0; i < sources; i++ {
				silent(t, fmt.Sprintf("127.0.0.%d", i+1), h.addr, DefaultLimits().PendingPrefix)
			}
			time.Sleep(200 * time.Millisecond)
			c, err := dialWith(second, h.gateway, h.digest, 2, h.genesis, h.provider, second, 8080, h.key)
			if err != nil {
				t.Fatalf("lease 2 is refused while lease 1's port is full: %v", err)
			}
			defer c.Close()
			echoRoundTrip(t, c, "x")
		})
	}
}

// A port that no line publishes closes at once: the caller need not send a byte, and it holds no place.
func TestAnUnpublishedPortClosesBeforeTheFirstByte(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go h.relay.Serve(context.Background(), ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("an unpublished port kept the connection open: %v", err)
	}
}

// A challenge proves the address it names, so it is answered only on that address's port.
func TestAChallengeIsAnsweredOnlyOnThePortItNames(t *testing.T) {
	agent := &challengeAgent{}
	h := challengeHarness(t, agent, DefaultLimits())
	second := twoPorts(t, h)
	if _, ok := askChallenge(t, second, h.challengeBytes(t, h.hostPort(), future(), nil)); ok || agent.answers.Load() != 0 {
		t.Fatal("a challenge for lease 1's port was answered on lease 2's port")
	}
	if _, ok := askChallenge(t, h.addr, h.challengeBytes(t, h.hostPort(), future(), nil)); !ok {
		t.Fatal("the challenge got no answer on its own port")
	}
}
