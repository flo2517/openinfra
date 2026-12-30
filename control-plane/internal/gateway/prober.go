package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/openinfra/network/internal/providerkey"
)

// Prober runs the endpoint-ownership probe against an endpoint, under the GW1
// address policy, and backs off after a failure so a bad endpoint cannot be
// hammered (ADR-069 Amendment 1).
type Prober struct {
	mu            sync.Mutex
	now           func() time.Time
	allowLoopback bool
	own           OwnSet
	transport     Transport
	// pins holds each provider's verified composite key. Set by SetStatementPin; without
	// it a probe with only an Ed25519 key is refused, not guessed at.
	pins *pinStore
	// onReplace is called after a pin is replaced, with the provider account, so every lease of that
	// provider is closed and reopened only on its next proof.
	onReplace func(account [32]byte)
	state     map[string]*backoff
	lastOK    map[string]time.Time // last successful probe, kept across back-off
	timeout   time.Duration
	// GE4: a host that fails backs off on every port, and a provider account has
	// a budget of failed probes per window, so one provider cannot make the
	// gateway dial its hosts over and over through many endpoints.
	hosts        map[string]*backoff
	accountFails map[[32]byte]*failBudget
}

// failBudget counts a provider account's failed probes in one window.
type failBudget struct {
	windowStart time.Time
	failures    int
}

// ProviderFailureBudget is how many failed probes one provider account may cause
// per ProviderFailureWindow before the gateway stops probing it (GE4). Local policy.
const (
	ProviderFailureBudget = 20
	ProviderFailureWindow = 10 * time.Minute
)

// ErrProbeBudget is returned while a provider account has used its failure budget.
var ErrProbeBudget = errors.New("provider account has used its failed-probe budget")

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
func NewProber(now func() time.Time, allowLoopback bool, own OwnSet) *Prober {
	return &Prober{now: now, allowLoopback: allowLoopback, own: own,
		state: make(map[string]*backoff), lastOK: make(map[string]time.Time), timeout: defaultProbeTimeout,
		hosts: make(map[string]*backoff), accountFails: make(map[[32]byte]*failBudget)}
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

// HasTransport reports whether the prober has the identity it signs challenges with. A prober
// without one refuses every probe.
func (p *Prober) HasTransport() bool {
	return p.transport.Key != nil
}

// SetTransport sets the identity the prober signs its challenges with. A prober without one refuses
// to probe: an unsigned challenge is not sent.
func (p *Prober) SetTransport(t Transport) {
	p.transport = t
}

// SetStatementPin sets the file where each provider's verified composite key is pinned.
func (p *Prober) SetStatementPin(path string) {
	p.pins = newPinStore(path, p.now)
}

// SetOnReplace sets the hook run after a pinned key is replaced.
func (p *Prober) SetOnReplace(fn func(account [32]byte)) {
	p.onReplace = fn
}

// ErrNoStatementPin is returned when a probe has an Ed25519 key but no pin file to resolve the composite key.
var ErrNoStatementPin = errors.New("gateway: no statement pin is configured, so the composite key cannot be resolved")

// ErrReplaceRefused is returned when a probe proved a changed key but the pin may not be replaced yet.
var ErrReplaceRefused = ErrReplaceLimited

// fetchVerified asks the endpoint for the statement on its own connection and verifies it. It pins nothing.
func (p *Prober) fetchVerified(ctx context.Context, endpoint string, chainKey []byte, fp [32]byte, c Challenge) ([]byte, error) {
	var chain [32]byte
	copy(chain[:], chainKey)
	dialer := net.Dialer{Timeout: p.timeout, Control: dialControl(p.allowLoopback, p.own)}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, fmt.Errorf("gateway: statement dial: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(p.timeout))
	return FetchStatement(conn, p.transport, c.Lease, p.now(), c.Genesis, c.Account, providerkey.ChainKey{Present: chain, Rotations: c.Rotations}, fp)
}

// proveComposite resolves the provider's composite key and proves the endpoint with it. A key is pinned only
// after the proof succeeds. A pinned key that fails is rechecked against a fresh statement: the
// same key means the failed answer stands; a different key that proves replaces the pin.
func (p *Prober) proveComposite(ctx context.Context, endpoint string, chainKey []byte, fp *[32]byte, c Challenge) error {
	if fp == nil || *fp == ([32]byte{}) {
		return fmt.Errorf("%w: the signed lease record names no key fingerprint", ErrProofRefused)
	}
	if p.pins == nil {
		return ErrNoStatementPin
	}
	pinned, pinChain, have, err := p.pins.Pinned(c.Genesis, c.Account)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrProofRefused, err)
	}
	// The record's fingerprint must name the pinned key too; a record that names another key goes
	// straight to a fresh statement, and the pin is used only when both agree.
	if have && bytes.Equal(pinChain, chainKey) && Fingerprint(pinned) == *fp {
		perr := p.probeOnce(ctx, endpoint, pinned, c)
		if perr == nil {
			return nil
		}
		if !errors.Is(perr, ErrBadSignature) {
			return perr
		}
		fresh, ferr := p.fetchVerified(ctx, endpoint, chainKey, *fp, c)
		if ferr != nil {
			return fmt.Errorf("%w: %w", ErrProofRefused, ferr)
		}
		if bytes.Equal(fresh, pinned) {
			return perr
		}
		return p.adopt(ctx, endpoint, fresh, chainKey, c)
	}
	// No pin, or the chain's key rotated: the statement must verify under the chain's current key.
	fresh, ferr := p.fetchVerified(ctx, endpoint, chainKey, *fp, c)
	if ferr != nil {
		return fmt.Errorf("%w: %w", ErrProofRefused, ferr)
	}
	return p.adopt(ctx, endpoint, fresh, chainKey, c)
}

// adopt proves the endpoint with a verified key, then pins it. The pin is replaced only when the proof passes,
// at most once per window; a replacement is logged with both fingerprints and closes the account's leases.
func (p *Prober) adopt(ctx context.Context, endpoint string, pub []byte, chainKey []byte, c Challenge) error {
	if err := p.probeOnce(ctx, endpoint, pub, c); err != nil {
		return err
	}
	var chain [32]byte
	copy(chain[:], chainKey)
	out, err := p.pins.Commit(c.Genesis, c.Account, chain[:], pub)
	if errors.Is(err, ErrReplaceLimited) {
		log.Printf("gateway: ALERT: a changed statement key for provider %x was proved, but its pin was replaced within the last %v; the lease stays closed", c.Account[:4], ReplaceWindow)
		return fmt.Errorf("%w", ErrReplaceLimited)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProofRefused, err)
	}
	if !out.Replaced {
		fp := Fingerprint(pub)
		log.Printf("gateway: statement key pinned for provider %x fingerprint %x", c.Account[:4], fp[:])
	}
	if out.Replaced {
		log.Printf("gateway: statement pin replaced for provider %x: old fingerprint %x, new fingerprint %x", c.Account[:4], out.OldFP[:], out.NewFP[:])
		if p.onReplace != nil {
			p.onReplace(c.Account)
		}
	}
	return nil
}

// Probe checks endpoint against the policy, honours its back-off, dials the
// literal address with the dial-time check, and runs the ownership exchange on
// that one connection.
func (p *Prober) Probe(ctx context.Context, endpoint string, key []byte, c Challenge) error {
	return p.probe(ctx, endpoint, key, nil, c)
}

// ProbeTarget probes a route target: its Ed25519 key is the chain's current key, and its fingerprint is
// the key_fingerprint of the signed lease record .
func (p *Prober) ProbeTarget(ctx context.Context, t Target, c Challenge) error {
	fp := t.Fingerprint
	return p.probe(ctx, t.Endpoint, t.Key, &fp, c)
}

func (p *Prober) probe(ctx context.Context, endpoint string, key []byte, fp *[32]byte, c Challenge) error {
	// GP1: the challenge must name the endpoint it is sent to. The caller is not
	// trusted to pass the same string twice.
	if c.Address != endpoint {
		return fmt.Errorf("%w: challenge names %q, the probe dials %q", ErrProofRefused, c.Address, endpoint)
	}
	if err := validateEndpoint(endpoint, p.allowLoopback, p.own); err != nil {
		return err
	}
	// GE4b: state is keyed by the parsed address, so every spelling of one
	// address shares one back-off and one connection budget.
	k := endpointKey(endpoint)
	host := hostKey(endpoint)
	p.mu.Lock()
	b := p.state[k]
	if b != nil && p.now().Before(b.next) {
		p.mu.Unlock()
		return fmt.Errorf("%w until %v", ErrBackingOff, b.next)
	}
	// A recently healthy endpoint keeps its own restart retry (restart note), so
	// the host's growing back-off does not stop it: the restart cost stays one
	// minute, and the account budget still bounds the rate.
	if hb := p.hosts[host]; hb != nil && p.now().Before(hb.next) && !p.recentlyHealthy(endpoint, p.now()) {
		p.mu.Unlock()
		return fmt.Errorf("%w: host %s until %v", ErrBackingOff, host, hb.next)
	}
	// GE4c: an exhausted budget stops new and failing endpoints only. A healthy
	// endpoint of the same account keeps being probed.
	if fb := p.accountFails[c.Account]; fb != nil && p.now().Sub(fb.windowStart) < ProviderFailureWindow &&
		fb.failures >= ProviderFailureBudget && !p.recentlyHealthy(endpoint, p.now()) {
		p.mu.Unlock()
		return ErrProbeBudget
	}
	p.mu.Unlock()

	// A failed statement counts as a failed probe below, so it backs off like any other failure.
	var err error
	if len(key) == ed25519.PublicKeySize {
		err = p.proveComposite(ctx, endpoint, key, fp, c)
	} else {
		err = p.probeOnce(ctx, endpoint, key, c)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if err == nil {
		delete(p.state, k)
		delete(p.hosts, host)
		p.lastOK[k] = now
		return nil
	}
	if !p.recentlyHealthy(endpoint, now) {
		p.recordHostFailure(host, now)
	}
	fb := p.accountFails[c.Account]
	if fb == nil || now.Sub(fb.windowStart) >= ProviderFailureWindow {
		fb = &failBudget{windowStart: now}
		p.accountFails[c.Account] = fb
	}
	// Restart retries of a recently healthy endpoint are bounded per endpoint and
	// do not spend the account's budget; every other failure does.
	if !p.recentlyHealthy(endpoint, now) {
		fb.failures++
	}
	// Read again under the lock: another probe may have recorded state while
	// this one was in flight, and a stale pointer would overwrite its back-off.
	b = p.state[k]
	if b == nil {
		b = &backoff{}
		p.state[k] = b
	}
	if b.failures == 0 {
		b.failingSince = now
	}
	b.failures++
	last, healthy := p.lastOK[k]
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

// recentlyHealthy reports whether the endpoint answered within RecentlyHealthy.
// Callers hold p.mu.
func (p *Prober) recentlyHealthy(endpoint string, now time.Time) bool {
	last, ok := p.lastOK[endpointKey(endpoint)]
	return ok && now.Sub(last) <= RecentlyHealthy
}

// recordHostFailure grows the host's back-off with its own failure count.
func (p *Prober) recordHostFailure(host string, now time.Time) {
	hb := p.hosts[host]
	if hb == nil {
		hb = &backoff{}
		p.hosts[host] = hb
	}
	hb.failures++
	hb.next = now.Add(backoffFor(hb.failures))
}

func (p *Prober) probeOnce(ctx context.Context, endpoint string, key []byte, c Challenge) error {
	dialer := net.Dialer{Timeout: p.timeout, Control: dialControl(p.allowLoopback, p.own)}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return fmt.Errorf("gateway: probe dial: %w", err)
	}
	defer conn.Close()
	return Probe(ctx, conn, key, c, p.transport, p.timeout)
}

// Failures reports consecutive probe failures for an endpoint.
func (p *Prober) Failures(endpoint string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if b := p.state[endpointKey(endpoint)]; b != nil {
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

// endpointKey is the canonical spelling of a literal host:port: the parsed
// address, unmapped, with its port. Every spelling of one address has one key
// (GE4b). A string that does not parse keys as itself and is refused earlier.
func endpointKey(endpoint string) string {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return endpoint
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
}

// hostKey is the canonical address of an endpoint, without its port.
func hostKey(endpoint string) string {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return endpoint
	}
	return ap.Addr().Unmap().String()
}
