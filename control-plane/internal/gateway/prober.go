package gateway

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"
)

// Prober runs the endpoint-ownership probe against an endpoint, under the GW1
// address policy, and backs off after a failure so a bad endpoint cannot be
// hammered (ADR-069 Amendment 1).
type Prober struct {
	mu            sync.Mutex
	now           func() time.Time
	allowLoopback bool
	own           map[string]bool
	state         map[string]*backoff
	lastOK        map[string]time.Time // last successful probe, kept across back-off
	timeout       time.Duration
}

type backoff struct {
	failures     int       // consecutive failures, all kinds
	slowFailures int       // failures after the fast-retry window, drive the back-off
	failingSince time.Time // first failure of the current run
	next         time.Time
}

// Restart handling (ADR-069 Amendment 1, restart note): a replica that answered
// in the last RecentlyHealthy is retried every FastRetryInterval (with jitter)
// for FastRetryWindow after its first failure, before the growing back-off starts.
// A replica that never answered keeps the growing back-off from its first failure.
const (
	RecentlyHealthy   = 5 * time.Minute
	FastRetryWindow   = 2 * time.Minute
	FastRetryInterval = 5 * time.Second
	fastRetryJitter   = 1 * time.Second
)

// ErrBackingOff is returned while an endpoint is inside its back-off window.
var ErrBackingOff = errors.New("endpoint is backing off after a failed probe")

// ErrProbeTimeout bounds each probe. The probe itself is bounded by it.
const defaultProbeTimeout = 5 * time.Second

// NewProber returns a prober. The clock and the own-address set are injected so
// tests need no network.
func NewProber(now func() time.Time, allowLoopback bool, own map[string]bool) *Prober {
	return &Prober{now: now, allowLoopback: allowLoopback, own: own,
		state: make(map[string]*backoff), lastOK: make(map[string]time.Time), timeout: defaultProbeTimeout}
}

// backoffFor is 1s after the first failure, doubling, capped at 10 minutes.
func backoffFor(failures int) time.Duration {
	d := time.Second
	for i := 1; i < failures && d < 10*time.Minute; i++ {
		d *= 2
	}
	if d > 10*time.Minute {
		d = 10 * time.Minute
	}
	return d
}

// Probe checks endpoint against the policy, honours its back-off, dials the
// literal address with the dial-time check, and runs the ownership exchange on
// that one connection.
func (p *Prober) Probe(ctx context.Context, endpoint string, key []byte, c Challenge) error {
	// GP1: the challenge must name the endpoint it is sent to. The caller is not
	// trusted to pass the same string twice.
	if c.Address != endpoint {
		return fmt.Errorf("%w: challenge names %q, the probe dials %q", ErrProofRefused, c.Address, endpoint)
	}
	if err := validateEndpoint(endpoint, p.allowLoopback, p.own); err != nil {
		return err
	}
	p.mu.Lock()
	b := p.state[endpoint]
	if b != nil && p.now().Before(b.next) {
		p.mu.Unlock()
		return fmt.Errorf("%w until %v", ErrBackingOff, b.next)
	}
	p.mu.Unlock()

	err := p.probeOnce(ctx, endpoint, key, c)

	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if err == nil {
		delete(p.state, endpoint)
		p.lastOK[endpoint] = now
		return nil
	}
	if b == nil {
		b = &backoff{}
		p.state[endpoint] = b
	}
	if b.failures == 0 {
		b.failingSince = now
	}
	b.failures++
	last, healthy := p.lastOK[endpoint]
	inWindow := now.Sub(b.failingSince) < FastRetryWindow
	if healthy && now.Sub(last) <= RecentlyHealthy && inWindow {
		j := (rand.Float64()*2 - 1) * float64(fastRetryJitter)
		b.next = now.Add(FastRetryInterval + time.Duration(j))
		return err
	}
	b.slowFailures++
	b.next = now.Add(backoffFor(b.slowFailures))
	return err
}

func (p *Prober) probeOnce(ctx context.Context, endpoint string, key []byte, c Challenge) error {
	dialer := net.Dialer{Timeout: p.timeout, Control: dialControl(p.allowLoopback)}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return fmt.Errorf("gateway: probe dial: %w", err)
	}
	defer conn.Close()
	return Probe(ctx, conn, key, c, p.timeout)
}

// Failures reports consecutive probe failures for an endpoint.
func (p *Prober) Failures(endpoint string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if b := p.state[endpoint]; b != nil {
		return b.failures
	}
	return 0
}

// ChallengeLimiter bounds the challenges an Agent answers per window, per
// source (IPv6 keyed by /64) and in total (GP3). It is the responder-side limit:
// a challenge from an arbitrary party must not make the Agent sign at will.
type ChallengeLimiter struct {
	mu         sync.Mutex
	now        func() time.Time
	perSource  int
	total      int
	window     time.Duration
	counts     map[string]*srcWindow
	totalStart time.Time
	totalCount int
}

// NewChallengeLimiter allows perSource challenges per source, and total in all,
// per window.
func NewChallengeLimiter(now func() time.Time, perSource, total int, window time.Duration) *ChallengeLimiter {
	return &ChallengeLimiter{now: now, perSource: perSource, total: total, window: window,
		counts: make(map[string]*srcWindow)}
}

// Allow records one challenge from source ("ip" or "ip:port") and reports
// whether it may be answered. A refused challenge still counts against its
// source, and nothing is signed for it.
func (l *ChallengeLimiter) Allow(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.totalStart) >= l.window {
		l.totalStart = now
		l.totalCount = 0
	}
	key := sourceKey(source)
	w := l.counts[key]
	if w == nil || now.Sub(w.start) >= l.window {
		if len(l.counts) > 10000 {
			l.counts = make(map[string]*srcWindow)
		}
		w = &srcWindow{start: now}
		l.counts[key] = w
	}
	w.count++
	if w.count > l.perSource {
		return false
	}
	if l.totalCount >= l.total {
		return false
	}
	l.totalCount++
	return true
}
