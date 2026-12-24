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
}

// TargetOf takes the address of a verified record: the endpoint the gateway dials (host_port),
// P and C, and the provider's account and the genesis the record was checked against. The
// composite key comes from the chain, never from the record, so the caller fills Key.
func TargetOf(r LeaseRecord) Target {
	return Target{Endpoint: r.HostPort, Port: r.Port, ContainerPort: r.ContainerPort, Account: r.Provider, Genesis: r.Genesis}
}

// FinalizedView is what the chain says about one group at one finalized block.
// Only Active leases whose tenant declared public ingress appear in Targets.
type FinalizedView struct {
	Number  uint64
	Hash    [32]byte
	Targets map[uint64]Target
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
	head      *SharedHead
	gw        *Gateway
	src       RouteSource
	prober    EndpointProber
	now       func() time.Time
	ttl       time.Duration
	group     Group
	routed    map[uint64]bool
	endpoints map[uint64]string
	targets   map[uint64]Target
}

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
	return &RouteBuilder{gw: gw, src: src, prober: prober, now: now, ttl: ttl, group: group, routed: map[uint64]bool{}, endpoints: map[uint64]string{}, targets: map[uint64]Target{}}, nil
}

// Refresh rebuilds the group's routes from one finalized view.
func (b *RouteBuilder) Refresh(ctx context.Context) error {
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
	if !found {
		// A definitive answer: the group is gone. Routes end now.
		b.clear()
		return ErrNoFinalizedView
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
		b.endpoints[r.lease] = view.Targets[r.lease].Endpoint
		b.targets[r.lease] = view.Targets[r.lease]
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
		if err := b.Refresh(ctx); err != nil {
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
