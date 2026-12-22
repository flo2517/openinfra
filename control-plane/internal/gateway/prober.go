package gateway

import (
	"context"
	"errors"
	"fmt"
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
	timeout       time.Duration
}

type backoff struct {
	failures int
	next     time.Time
}

// ErrBackingOff is returned while an endpoint is inside its back-off window.
var ErrBackingOff = errors.New("endpoint is backing off after a failed probe")

// ErrProbeTimeout bounds each probe. The probe itself is bounded by it.
const defaultProbeTimeout = 5 * time.Second

// NewProber returns a prober. The clock and the own-address set are injected so
// tests need no network.
func NewProber(now func() time.Time, allowLoopback bool, own map[string]bool) *Prober {
	return &Prober{now: now, allowLoopback: allowLoopback, own: own,
		state: make(map[string]*backoff), timeout: defaultProbeTimeout}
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
	if err == nil {
		delete(p.state, endpoint)
		return nil
	}
	if b == nil {
		b = &backoff{}
		p.state[endpoint] = b
	}
	b.failures++
	b.next = p.now().Add(backoffFor(b.failures))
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

// ChallengeLimiter bounds the challenges one source may make an Agent answer
// per window. It is the responder-side limit (a challenge from an arbitrary
// party must not make the Agent sign at will).
type ChallengeLimiter struct {
	mu     sync.Mutex
	now    func() time.Time
	max    int
	window time.Duration
	counts map[string]*srcWindow
}

// NewChallengeLimiter allows max challenges per source per window.
func NewChallengeLimiter(now func() time.Time, max int, window time.Duration) *ChallengeLimiter {
	return &ChallengeLimiter{now: now, max: max, window: window, counts: make(map[string]*srcWindow)}
}

// Allow records one challenge from source and reports whether it may be answered.
func (l *ChallengeLimiter) Allow(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := l.counts[source]
	if w == nil || now.Sub(w.start) >= l.window {
		if len(l.counts) > 10000 {
			l.counts = make(map[string]*srcWindow)
		}
		w = &srcWindow{start: now}
		l.counts[source] = w
	}
	w.count++
	return w.count <= l.max
}
