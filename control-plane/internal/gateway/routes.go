package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

// Target is one Active lease of a group, as read at a finalized block: where
// its Agent listens, the provider's account and the finalized composite key the
// proof is checked against (GP4: the key comes from chain state, not the Agent).
type Target struct {
	Endpoint string
	Account  [32]byte
	Genesis  [32]byte
	Key      []byte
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
	FinalizedView(ctx context.Context, commitment [32]byte) (FinalizedView, bool, error)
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
	gw        *Gateway
	src       RouteSource
	prober    EndpointProber
	now       func() time.Time
	ttl       time.Duration
	group     [32]byte
	routed    map[uint64]bool
	endpoints map[uint64]string
}

// NewRouteBuilder returns a builder for one group. The observation ttl is the
// longest a route may live without a refresh, so it should be at least the
// refresh interval plus slack.
func NewRouteBuilder(gw *Gateway, src RouteSource, prober EndpointProber, group [32]byte, ttl time.Duration, now func() time.Time) (*RouteBuilder, error) {
	if gw == nil || src == nil || prober == nil || now == nil {
		return nil, errors.New("route builder needs a gateway, a source, a prober and a clock")
	}
	if ttl <= 0 {
		return nil, errors.New("route builder needs a positive ttl")
	}
	return &RouteBuilder{gw: gw, src: src, prober: prober, now: now, ttl: ttl, group: group, routed: map[uint64]bool{}, endpoints: map[uint64]string{}}, nil
}

// Refresh rebuilds the group's routes from one finalized view.
func (b *RouteBuilder) Refresh(ctx context.Context) error {
	view, found, err := b.src.FinalizedView(ctx, b.group)
	if err != nil {
		b.clear()
		return fmt.Errorf("%w: %v", ErrNoFinalizedView, err)
	}
	if !found {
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
	candidates := make([]uint64, 0, len(view.Targets))
	eps := make(map[uint64]string, len(view.Targets))
	for lease, t := range view.Targets {
		candidates = append(candidates, lease)
		eps[lease] = t.Endpoint
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })
	if err := b.gw.SetRoutes(candidates, eps); err != nil {
		b.clear()
		return err
	}

	for lease, t := range view.Targets {
		c, err := b.challenge(lease, t, view)
		if err != nil {
			b.drop(lease)
			continue
		}
		if err := b.prober.Probe(ctx, t.Endpoint, t.Key, c); err != nil {
			b.drop(lease)
			continue
		}
		b.gw.Record(replicaroute.Observation{
			Lease: lease, Observer: SelfObserver, Sequence: view.Number,
			Healthy: true, Deadline: b.now().Add(b.ttl),
		})
		b.routed[lease] = true
		b.endpoints[lease] = t.Endpoint
	}
	return b.publish()
}

// publish hands the proven leases to the gateway's router. Only leases that
// passed their proof in this refresh are routable.
func (b *RouteBuilder) publish() error {
	group := b.Routed()
	sort.Slice(group, func(i, j int) bool { return group[i] < group[j] })
	eps := make(map[uint64]string, len(group))
	for _, l := range group {
		eps[l] = b.endpoints[l]
	}
	return b.gw.SetRoutes(group, eps)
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
