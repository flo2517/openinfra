package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

// Target is one Active lease of a group, as read at a finalized block: where
// its Agent listens, the provider's account and the finalized composite key the
// proof is checked against (GP4: the key comes from chain state, not the Agent).
type Target struct {
	Endpoint string
	Port     uint16 // P: the host port the Agent published for the lease (the record's port)
	// ContainerPort is C, the record's container_port (version 2). Zero for a version 1
	// record, which names no container and so routes to nothing (ADR-069 Amendment 5 §4).
	ContainerPort uint16
	// Digest is the SHA-256 of the declaration payload the route is open for (Amendment 5, section 3).
	// The opening names it. Zero for a route with no declaration.
	Digest  [32]byte
	Account [32]byte
	Genesis [32]byte
	Key     []byte
	// Fingerprint is the key_fingerprint of the signed lease record (ADR-069 Amendment 3): the
	// composite key a statement must hash to .
	Fingerprint [32]byte
	// Own marks a lease of an own-domain name: it is routed only for the names it proved, and never
	// chosen for the gateway's other names (pickTarget skips it).
	Own bool
}

// TargetOf takes the address of a verified record: the endpoint the gateway dials (host_port),
// P and C, and the provider's account and the genesis the record was checked against. The
// composite key comes from the chain, never from the record, so the caller fills Key.
func TargetOf(r LeaseRecord) Target {
	return Target{Endpoint: r.HostPort, Port: r.Port, ContainerPort: r.ContainerPort, Account: r.Provider, Genesis: r.Genesis}
}

// TargetProber is a prober that takes the whole target, so the fingerprint reaches the proof.
type TargetProber interface {
	ProbeTarget(ctx context.Context, t Target, c Challenge) error
}

// ErrStaleHead is returned when the finalized head has not advanced for StaleHeadBound.
var ErrStaleHead = errors.New("gateway: the finalized head has not advanced for 60 s; the routes are closed until it does")

// ErrStaleView is returned when the view's chain time is too old, or dated after the gateway's clock by more
// than ChainClockAllowance. The gateway's clock being wrong by more than the allowance refuses routes (fail
// closed): a clock behind the chain is refused as a dated-after view, a clock ahead as an old one.
var ErrStaleView = errors.New("gateway: the view is too old by the chain's clock; the routes are closed")

// ViewMaxAge is 20 blocks of 3 s (the ADR's lag rule) plus ChainClockAllowance for clocks and finality.
// ChainClockAllowance bounds the disagreement between the gateway's clock and the chain's.
const (
	ViewMaxAge          = StaleHeadBound + ChainClockAllowance
	ChainClockAllowance = 30 * time.Second
)

// StaleHeadBound is how long the routes may stand without a new finalized head or a successful chain read
// (ADR-069: the head has not advanced for 60 s). RefreshLimit bounds one refresh.
const (
	StaleHeadBound = 60 * time.Second
	RefreshLimit   = 20 * time.Second
)

// pinReplacer is a prober that reports a replaced pin, so the route builder closes that provider's leases.
type pinReplacer interface {
	SetOnReplace(fn func(account [32]byte))
}

// FinalizedView is what the chain says about one group at one finalized block.
// Only Active leases whose tenant declared public ingress appear in Targets.
type FinalizedView struct {
	Number  uint64
	Hash    [32]byte
	Targets map[uint64]Target
	// ChainTime is the chain's clock at this head (Timestamp.Now). Zero when the source does not read it.
	ChainTime time.Time
}

// RouteSource reads a group's view at the finalized head. The chain reader
// that satisfies it is not wired yet (ADR-069 scope, see the PR).
type RouteSource interface {
	FinalizedView(ctx context.Context, consumer, commitment [32]byte) (FinalizedView, bool, error)
}

// Group names one replica group on chain: the consumer that placed it and the
// commitment. A commitment alone does not name a group (the consumer is part of the key).
type Group struct {
	Consumer   [32]byte
	Commitment [32]byte
}

// EndpointProber proves that an endpoint is owned by its lease (ADR-069 Amendment 1).
// *Prober satisfies it.
type EndpointProber interface {
	Probe(ctx context.Context, endpoint string, key []byte, c Challenge) error
}

// SelfObserver names the gateway's own probe results in the health table. New
// must list it in AllowedObservers, or every probe is refused.
const SelfObserver = "gateway"

// ErrNoFinalizedView is returned when the finalized group cannot be read or is unknown.
var ErrNoFinalizedView = errors.New("no finalized view of this group")

// RouteBuilder rebuilds a group's routes from finalized state. Each Refresh
// removes the routes of every lease that is no longer Active, and of every
// lease that fails its proof. A failed read clears the whole group, so the
// gateway never keeps routing on a view it cannot confirm (fail closed).
type RouteBuilder struct {
	head   *SharedHead
	gw     *Gateway
	src    RouteSource
	prober EndpointProber
	now    func() time.Time
	ttl    time.Duration
	group  Group
	routed map[uint64]bool
	// headNumber is the finalized block the last read advanced to, and headAt when it did. The
	// routes close when neither a read nor a new head has come for StaleHeadBound.
	headNumber uint64
	headAt     time.Time
	headSeen   bool
	// replaced holds the provider accounts whose pinned key was replaced during a probe .
	replacedMu sync.Mutex
	replaced   map[[32]byte]bool
	endpoints  map[uint64]string
	targets    map[uint64]Target
	// onLeaseEnd is told when the chain says a lease is over (LeaseOver), so the own-domain
	// name table closes that lease's names in the same step (ADR-082 Amendment 1).
	onLeaseEnd func(lease uint64)
	// Own-domain leases (optional): read in the same refresh, at the same pinned head, through
	// the same checks, and marked Own. ownSeen is when each of them last passed a refresh.
	ownSrc  OwnLeaseSource
	ownWant func() map[uint64][32]byte
	ownMu   sync.Mutex
	ownSeen map[uint64]time.Time
}

// OwnLeaseSource reads the own-domain leases in want (lease -> declaring account) at the pinned head
// of ctx. It returns only the leases that are active, that belong to the declaring account, and whose
// signed record verifies; any other lease is left out. A lease that errors is left out too, so one
// customer's lease cannot break the group's view.
type OwnLeaseSource interface {
	OwnTargets(ctx context.Context, want map[uint64][32]byte) (map[uint64]Target, error)
}

// WithOwnLeases makes the builder also route the own-domain leases that want names. Without it the
// builder is exactly the group builder it was.
func (b *RouteBuilder) WithOwnLeases(src OwnLeaseSource, want func() map[uint64][32]byte) {
	b.ownSrc, b.ownWant = src, want
	b.ownSeen = map[uint64]time.Time{}
}

// OwnLive reports whether an own-domain lease passed a refresh within StaleHeadBound. A lease that
// has not is not live: no new connection goes to it, and the name comes back at the next good read.
func (b *RouteBuilder) OwnLive(lease uint64) bool {
	b.ownMu.Lock()
	defer b.ownMu.Unlock()
	at, ok := b.ownSeen[lease]
	return ok && b.now().Sub(at) <= StaleHeadBound
}

// HeadNumber is the finalized block of the last refresh that advanced the head. It is read
// by the SNI listener, so it is taken under the own-state lock.
func (b *RouteBuilder) HeadNumber() uint64 {
	b.ownMu.Lock()
	defer b.ownMu.Unlock()
	return b.headNumber
}

// WithLeaseEnd sets the hook that runs when the chain says a lease is over.
func (b *RouteBuilder) WithLeaseEnd(fn func(lease uint64)) { b.onLeaseEnd = fn }

// NewRouteBuilder returns a builder for one group. The observation ttl is the
// longest a route may live without a refresh, so it should be at least the
// refresh interval plus slack.
func NewRouteBuilder(gw *Gateway, src RouteSource, prober EndpointProber, group Group, ttl time.Duration, now func() time.Time) (*RouteBuilder, error) {
	if gw == nil || src == nil || prober == nil || now == nil {
		return nil, errors.New("route builder needs a gateway, a source, a prober and a clock")
	}
	if ttl <= 0 {
		return nil, errors.New("route builder needs a positive ttl")
	}
	b := &RouteBuilder{gw: gw, src: src, prober: prober, now: now, ttl: ttl, group: group, routed: map[uint64]bool{}, endpoints: map[uint64]string{}, targets: map[uint64]Target{}, replaced: map[[32]byte]bool{}}
	if pr, ok := prober.(pinReplacer); ok {
		// The hook runs inside a probe goroutine, so it only records the account; Refresh drops its leases.
		pr.SetOnReplace(func(account [32]byte) {
			b.replacedMu.Lock()
			b.replaced[account] = true
			b.replacedMu.Unlock()
		})
	}
	return b, nil
}

// Refresh rebuilds the group's routes from one finalized view.
func (b *RouteBuilder) Refresh(ctx context.Context) error {
	// The finalized head has not advanced for StaleHeadBound (the ADR's 60 s rule), or the chain could
	// not be read for that long: the group's routes close, and open connections with them.
	if b.headSeen && b.now().Sub(b.headAt) > StaleHeadBound {
		log.Printf("gateway: routes closed: no finalized head for %v (limit %v)", b.now().Sub(b.headAt), StaleHeadBound)
		b.clear()
	}
	// GC10b: the chain reads of a refresh run at a pinned finalized head, from the same
	// source as the intake (GC12). A refused head leaves the routes as they are.
	if b.head != nil {
		pinned, err := b.head.Pin(ctx)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNoFinalizedView, err)
		}
		ctx = pinned
	}
	view, found, err := b.src.FinalizedView(ctx, b.group.Consumer, b.group.Commitment)
	if err != nil {
		// A failed read keeps the last proven routes. Their observations expire
		// at ttl, which is the revocation bound, so a revoked tenant cannot
		// outlive it even if the chain stays unreadable.
		return fmt.Errorf("%w: %v", ErrNoFinalizedView, err)
	}
	if found && (!b.headSeen || view.Number > b.headNumber) {
		b.ownMu.Lock()
		b.headNumber = view.Number
		b.ownMu.Unlock()
		b.headAt, b.headSeen = b.now(), true
	}
	// The view is measured by the chain's own clock. A view older than ViewMaxAge (20 blocks of 3 s, plus
	// the clock and finality allowance), or one dated after the gateway's clock by more than the allowance,
	// closes the routes and is not probed: a node that lags while still advancing is caught here.
	if found && !view.ChainTime.IsZero() {
		age := b.now().Sub(view.ChainTime)
		if age > ViewMaxAge {
			log.Printf("gateway: routes closed by the view-age rule: block %d is %v old by the gateway's clock (limit %v)", view.Number, age, ViewMaxAge)
			b.clear()
			return ErrStaleView
		}
		if age < -ChainClockAllowance {
			log.Printf("gateway: routes closed by the clock rule: block %d is dated %v after the gateway's clock (allowance %v); check the gateway's clock", view.Number, -age, ChainClockAllowance)
			b.clear()
			return ErrStaleView
		}
	}
	// A head that stands still is stale too: its routes are not probed again until it moves.
	if found && b.headSeen && b.now().Sub(b.headAt) > StaleHeadBound {
		log.Printf("gateway: routes closed by the head-stall rule: block %d has not advanced for %v (limit %v)", view.Number, b.now().Sub(b.headAt), StaleHeadBound)
		b.clear()
		return ErrStaleHead
	}
	if !found {
		// A definitive answer: the group is gone. Routes end now, unless the gateway also serves
		// own-domain names, which do not depend on the group.
		if b.ownSrc == nil {
			b.clear()
			return ErrNoFinalizedView
		}
		view = FinalizedView{Targets: map[uint64]Target{}}
	}
	// Own-domain leases join the same view, marked Own. A failed read leaves them out, so they
	// drop, and the group is not affected.
	if b.ownSrc != nil && b.ownWant != nil {
		ot, err := b.ownSrc.OwnTargets(ctx, b.ownWant())
		if err != nil {
			log.Printf("gateway: own-domain leases not read this refresh: %v", err)
		}
		merged := make(map[uint64]Target, len(view.Targets)+len(ot))
		for l, t := range view.Targets {
			merged[l] = t
		}
		for l, t := range ot {
			if _, dup := merged[l]; dup {
				continue
			}
			t.Own = true
			merged[l] = t
		}
		view.Targets = merged
	}

	for lease := range b.routed {
		if _, active := view.Targets[lease]; !active {
			b.drop(lease)
		}
	}

	// The health table records only leases of the gateway's group, so the
	// group must hold every candidate before any probe is recorded. Routing
	// still uses only leases with a passing observation, so an unproven
	// candidate is never routed.
	// A target outside the address policy is skipped and logged. The rest of
	// the group still routes, so one bad provider cannot take a tenant's site down.
	candidates := make([]uint64, 0, len(view.Targets))
	eps := make(map[uint64]string, len(view.Targets))
	own, err := buildOwn(b.gw.cfg, readInterfaces)
	if err != nil {
		// Fail closed: without the own-address set no route is proven, so the
		// group's routes end now, as with any other refusal of the view.
		b.clear()
		return err
	}
	for lease, t := range view.Targets {
		if err := validateEndpoint(t.Endpoint, b.gw.cfg.AllowLoopbackEndpoints, own); err != nil {
			log.Printf("gateway: lease %d skipped, endpoint refused by policy: %v", lease, err)
			b.drop(lease)
			continue
		}
		// A routed lease whose record names another address stops routing at once. Its old observation
		// must not carry traffic to an address that has not been proved yet.
		if b.routed[lease] && b.endpoints[lease] != t.Endpoint {
			b.drop(lease)
		}
		candidates = append(candidates, lease)
		eps[lease] = t.Endpoint
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })
	candTargets := make(map[uint64]Target, len(candidates))
	for _, lease := range candidates {
		candTargets[lease] = view.Targets[lease]
	}
	if err := b.gw.SetRouteTargets(candidates, candTargets); err != nil {
		b.clear()
		return err
	}

	// GR3: the probes run together under one budget shorter than the slack
	// between the refresh interval and the ttl. Two slow replicas cannot push a
	// healthy lease past its deadline.
	type outcome struct {
		lease uint64
		err   error
	}
	pctx, cancel := context.WithTimeout(ctx, ProbeBudget)
	defer cancel()
	results := make(chan outcome, len(candidates))
	var wg sync.WaitGroup
	for _, lease := range candidates {
		t := view.Targets[lease]
		c, err := b.challenge(lease, t, view)
		if err != nil {
			results <- outcome{lease: lease, err: err}
			continue
		}
		wg.Add(1)
		go func(lease uint64, t Target, c Challenge) {
			defer wg.Done()
			if tp, ok := b.prober.(TargetProber); ok {
				results <- outcome{lease: lease, err: tp.ProbeTarget(pctx, t, c)}
				return
			}
			results <- outcome{lease: lease, err: b.prober.Probe(pctx, t.Endpoint, t.Key, c)}
		}(lease, t, c)
	}
	wg.Wait()
	close(results)
	for r := range results {
		if r.err != nil {
			log.Printf("gateway: lease %d skipped, proof refused: %v", r.lease, r.err)
			b.drop(r.lease)
			continue
		}
		b.gw.Record(replicaroute.Observation{
			Lease: r.lease, Observer: SelfObserver, Sequence: view.Number,
			Healthy: true, Deadline: b.now().Add(b.ttl),
		})
		b.routed[r.lease] = true
		if view.Targets[r.lease].Own {
			b.ownMu.Lock()
			if b.ownSeen == nil {
				b.ownSeen = map[uint64]time.Time{}
			}
			b.ownSeen[r.lease] = b.now()
			b.ownMu.Unlock()
		}
		rt := view.Targets[r.lease]
		log.Printf("gateway: lease %d routed to provider %x, fingerprint %x", r.lease, rt.Account[:4], rt.Fingerprint[:])
		b.endpoints[r.lease] = view.Targets[r.lease].Endpoint
		b.targets[r.lease] = view.Targets[r.lease]
	}
	// A replaced pin closes every lease of that provider. They are routed again only
	// by their next proof, which runs against the new pin.
	b.replacedMu.Lock()
	replaced := b.replaced
	b.replaced = map[[32]byte]bool{}
	b.replacedMu.Unlock()
	for lease := range b.routed {
		if t, ok := view.Targets[lease]; ok && replaced[t.Account] {
			b.drop(lease)
		}
	}
	return b.publish()
}

// publish hands the proven leases to the gateway's router. Only leases that
// passed their proof in this refresh are routable.
func (b *RouteBuilder) publish() error {
	group := b.Routed()
	sort.Slice(group, func(i, j int) bool { return group[i] < group[j] })
	targets := make(map[uint64]Target, len(group))
	for _, l := range group {
		targets[l] = b.targets[l]
	}
	return b.gw.SetRouteTargets(group, targets)
}

// Default refresh timing from ADR-069's revocation bound: a revoked lease
// stops routing within 2 finalized blocks (3 s slots) plus one refresh.
const (
	DefaultRefreshInterval = 10 * time.Second
	DefaultRouteTTL        = DefaultRefreshInterval + 2*3*time.Second
	// ProbeBudget bounds one refresh's probes together. It must stay below the
	// slack ttl - interval (6 s), so a healthy lease outlives a slow probe.
	ProbeBudget = 4 * time.Second
)

// Jittered spreads a base interval by up to 10% either way, so gateways do not
// all probe at the same instant. r is a uniform value in [0, 1).
func Jittered(base time.Duration, r float64) time.Duration {
	f := 0.9 + 0.2*r
	return time.Duration(float64(base) * f)
}

// Run refreshes the group at a jittered interval until ctx ends. A failed
// refresh is logged and the loop continues: routes still end at ttl.
func (b *RouteBuilder) Run(ctx context.Context, interval time.Duration, rnd func() float64) error {
	for {
		// A refresh has a time limit of its own, so a hung chain read cannot hold the staleness check.
		rctx, cancel := context.WithTimeout(ctx, RefreshLimit)
		err := b.Refresh(rctx)
		cancel()
		if err != nil {
			log.Printf("gateway: refresh failed: %v", err)
		}
		t := time.NewTimer(Jittered(interval, rnd()))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Routed returns the leases the last refresh proved.
func (b *RouteBuilder) Routed() []uint64 {
	var out []uint64
	for l := range b.routed {
		out = append(out, l)
	}
	return out
}

func (b *RouteBuilder) drop(lease uint64) {
	b.gw.Forget(lease)
	delete(b.routed, lease)
	delete(b.endpoints, lease)
	delete(b.targets, lease)
	b.ownMu.Lock()
	delete(b.ownSeen, lease)
	b.ownMu.Unlock()
}

// LeaseOver ends a lease's own-domain names. It is for the finalized chain only: the lease
// ended, or its pin or statement was lost (DN29). A route that is merely dropped (a stalled
// head, an endpoint refused) does not call it, so names come back with the route.
func (b *RouteBuilder) LeaseOver(lease uint64) {
	b.drop(lease)
	if b.onLeaseEnd != nil {
		b.onLeaseEnd(lease)
	}
}

func (b *RouteBuilder) clear() {
	for lease := range b.routed {
		b.drop(lease)
	}
}

// challenge builds a fresh challenge for one lease, at the finalized block of
// the view, so the gateway (not the Agent) chooses the block and the nonce.
func (b *RouteBuilder) challenge(lease uint64, t Target, view FinalizedView) (Challenge, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Challenge{}, err
	}
	return Challenge{
		Nonce:              nonce,
		Genesis:            t.Genesis,
		Account:            t.Account,
		Lease:              lease,
		FinalizedBlock:     view.Number,
		FinalizedBlockHash: view.Hash,
		Address:            t.Endpoint,
	}, nil
}

// WithHead makes every refresh read at the shared finalized head (GC10b, GC12).
func (b *RouteBuilder) WithHead(h *SharedHead) { b.head = h }
