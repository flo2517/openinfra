package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

// closedEndpointOn returns host:port with a port nothing listens on, so a probe
// there fails (GE4 tests need failing probes without a server).
func closedEndpointOn(t *testing.T, host string) string {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func closedEndpoint(t *testing.T) string { return closedEndpointOn(t, "127.0.0.1") }

func failingChallenge(endpoint string, account byte) Challenge {
	return Challenge{Address: endpoint, Account: [32]byte{account}}
}

// GE4: a host that fails backs off on every one of its ports, not only the one
// that failed.
func TestAFailingHostBacksOffOnEveryPort(t *testing.T) {
	cur := time.Unix(1000, 0)
	p := NewProber(func() time.Time { return cur }, true, map[string]bool{"10.9.9.9": true})
	ep := closedEndpoint(t)
	other := closedEndpoint(t) // same host, another port
	if other == ep {
		t.Fatal("setup: the two endpoints are the same")
	}
	if err := p.Probe(context.Background(), ep, make([]byte, 32), failingChallenge(ep, 1)); err == nil {
		t.Fatal("setup: a closed port answered")
	}
	err := p.Probe(context.Background(), other, make([]byte, 32), failingChallenge(other, 1))
	if !errors.Is(err, ErrBackingOff) {
		t.Fatalf("another port on a failing host was dialed: %v", err)
	}
}

// GE4: one provider account has a failed-probe budget per window; another account
// and the next window are unaffected.
func TestAProviderAccountHasAFailedProbeBudget(t *testing.T) {
	cur := time.Unix(1000, 0)
	p := NewProber(func() time.Time { return cur }, true, map[string]bool{"10.9.9.9": true})
	ctx := context.Background()
	key := make([]byte, 32)
	for i := 0; i < ProviderFailureBudget; i++ {
		// Each probe is a different host, so no host back-off stops it: only the
		// account budget can.
		ep := closedEndpointOn(t, fmt.Sprintf("127.0.1.%d", i+1))
		_ = p.Probe(ctx, ep, key, failingChallenge(ep, 7))
		cur = cur.Add(time.Millisecond)
	}
	ep := closedEndpointOn(t, "127.0.2.1")
	if err := p.Probe(ctx, ep, key, failingChallenge(ep, 7)); !errors.Is(err, ErrProbeBudget) {
		t.Fatalf("the account is over budget but was probed: %v", err)
	}
	other := closedEndpointOn(t, "127.0.3.1")
	if err := p.Probe(ctx, other, key, failingChallenge(other, 8)); errors.Is(err, ErrProbeBudget) {
		t.Fatal("another account was stopped by this account's budget")
	}
	cur = cur.Add(ProviderFailureWindow)
	ep = closedEndpointOn(t, "127.0.2.1")
	if err := p.Probe(ctx, ep, key, failingChallenge(ep, 7)); errors.Is(err, ErrProbeBudget) {
		t.Fatal("the budget did not reset with its window")
	}
}
