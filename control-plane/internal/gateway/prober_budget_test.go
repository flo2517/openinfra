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
	p := NewProber(func() time.Time { return cur }, true, ownOf("10.9.9.9"))
	p.SetTransport(testTransport(t))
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
	p := NewProber(func() time.Time { return cur }, true, ownOf("10.9.9.9"))
	p.SetTransport(testTransport(t))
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

// GE4b: five spellings of one address share one back-off, so the reviewer's
// five connections become one.
func TestSpellingsOfOneAddressShareOneBackOff(t *testing.T) {
	cur := time.Unix(1000, 0)
	p := NewProber(func() time.Time { return cur }, true, ownOf("10.9.9.9"))
	p.SetTransport(testTransport(t))
	ep := closedEndpoint(t)
	_, port, _ := net.SplitHostPort(ep)
	key := make([]byte, 32)
	if err := p.Probe(context.Background(), ep, key, failingChallenge(ep, 1)); err == nil {
		t.Fatal("setup: a closed port answered")
	}
	for _, spelling := range []string{"[::ffff:127.0.0.1]:" + port, "[::ffff:7f00:1]:" + port} {
		err := p.Probe(context.Background(), spelling, key, failingChallenge(spelling, 1))
		if !errors.Is(err, ErrBackingOff) {
			t.Fatalf("the spelling %q was dialled again: %v", spelling, err)
		}
	}
}

// GE4c: an exhausted budget stops a new endpoint of the account, but a healthy
// endpoint of the same account is still probed.
func TestAnExhaustedBudgetKeepsHealthyEndpointsProbed(t *testing.T) {
	cur := time.Unix(1000, 0)
	p := NewProber(func() time.Time { return cur }, true, ownOf("10.9.9.9"))
	p.SetTransport(testTransport(t))
	ctx := context.Background()
	key := make([]byte, 32)
	healthy := closedEndpointOn(t, "127.0.5.1")
	p.lastOK[endpointKey(healthy)] = cur // answered just now
	for i := 0; i < ProviderFailureBudget; i++ {
		ep := closedEndpointOn(t, fmt.Sprintf("127.0.1.%d", i+1))
		_ = p.Probe(ctx, ep, key, failingChallenge(ep, 7))
		cur = cur.Add(time.Millisecond)
	}
	fresh := closedEndpointOn(t, "127.0.2.1")
	if err := p.Probe(ctx, fresh, key, failingChallenge(fresh, 7)); !errors.Is(err, ErrProbeBudget) {
		t.Fatalf("a new endpoint of an exhausted account was probed: %v", err)
	}
	if err := p.Probe(ctx, healthy, key, failingChallenge(healthy, 7)); errors.Is(err, ErrProbeBudget) {
		t.Fatalf("a healthy endpoint lost its probes with the budget: %v", err)
	}
}
