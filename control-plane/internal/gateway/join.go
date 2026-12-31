package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
)

// Declared joins the ingress caller to the route builder (ADR-069 Amendment 2).
// Decide is the only way a decision reaches the join (GJ2).
//
// Per lease the join keeps the highest revision it has applied, open or
// withdrawn. A decision at or below that revision changes nothing, so an
// opening at revision N cannot reopen a route after a withdrawal at N+1 (GJ1).
// The memory is kept for the life of the process. After a restart it starts
// empty, and the revision store, which persists the highest revision recorded
// per (lease, gateway) pair, refuses any older declaration before it reaches
// the join. The store's crash window (see revstore.go) is the only gap.
type Declared struct {
	mu     sync.Mutex
	routes map[uint64]declaredRoute
	noted  map[noteKey]bool // "no route" reasons already logged, once per lease and reason
}

type noteKey struct {
	lease  uint64
	reason string
}

// noteOnce logs a refusal of a route once per lease and reason, not at every refresh.
// Callers hold d.mu.
func (d *Declared) noteOnce(lease uint64, reason, format string, args ...any) {
	if d.noted == nil {
		d.noted = map[noteKey]bool{}
	}
	k := noteKey{lease, reason}
	if d.noted[k] {
		return
	}
	d.noted[k] = true
	log.Printf(format, args...)
}

type declaredRoute struct {
	revision uint64
	open     bool
	consumer [32]byte // the lease's consumer, set while the route is open
	port     uint16
	expiry   uint64
	digest   [32]byte // SHA-256 of the declaration's payload, named by the opening
}

// maxDeclaredLeases bounds the join's memory: one entry per lease that was ever
// declared. A declaration for a new lease past the bound opens nothing (and is not
// stored), so the memory stays bounded however many declarations arrive.
const maxDeclaredLeases = 4096

// NewDeclared returns an empty join: no lease routes until a declaration opens it.
func NewDeclared() *Declared {
	return &Declared{routes: map[uint64]declaredRoute{}}
}

// Decide runs the caller on one declaration at the given head and applies its
// decision to the join. An error leaves the join unchanged.
//
// The caller does chain reads and a store write, so it runs without the join's
// lock. Only the apply step takes the lock. Results may arrive in any order, and
// the per-lease revision check in record puts them in revision order anyway.
//
// A withdrawal takes effect at the next route refresh. If the chain cannot be
// read, the route ends at its ttl (DefaultRouteTTL), the revocation bound.
func (d *Declared) Decide(ctx context.Context, c *IngressCaller, decl IngressDeclaration, head uint64) (Decision, error) {
	if c == nil {
		return Decision{}, errors.New("declared join needs an ingress caller")
	}
	dec, err := c.Decide(ctx, decl, head)
	// GJ6: a revision the caller stored is applied even when the call then
	// returns an error (a refused port or expiry). Otherwise the old route stays
	// listed after a newer declaration was recorded. The tenant must sign a new
	// revision to open it again.
	if !dec.Recorded {
		return dec, err
	}
	return d.apply(c, decl, dec, err)
}

// apply puts one recorded decision in the join. The served set is read again under the join's lock:
// a consumer can be taken out while its declaration is being decided, and StopServing comes before
// CloseConsumer. So an opening is either seen here as no longer served, or already in the join when
// CloseConsumer runs.
func (d *Declared) apply(c *IngressCaller, decl IngressDeclaration, dec Decision, err error) (Decision, error) {
	d.mu.Lock()
	if dec.Open && !c.serves(dec.Consumer) {
		dec = Decision{Reason: "the lease is not in the group this gateway serves", Recorded: true}
		err = ErrIngressRefused
	}
	berr := d.record(decl, dec)
	d.mu.Unlock()
	if berr != nil && err == nil {
		// GC16: the join is full. The declaration is not applied, and the answer is
		// a retryable 503 (ErrIngressDecision), not a 204 that never routes.
		return Decision{Recorded: true}, fmt.Errorf("%w: %v", ErrIngressDecision, berr)
	}
	return dec, err
}

// record applies one decision. Callers hold d.mu. It returns an error only when the join
// is full and the decision would open a new lease (GC16).
func (d *Declared) record(decl IngressDeclaration, dec Decision) error {
	cur, seen := d.routes[decl.Lease]
	if seen && decl.Revision <= cur.revision {
		return nil // GJ1: not above the highest revision applied for this lease
	}
	switch {
	case dec.Open:
		if !seen && len(d.routes) >= maxDeclaredLeases {
			return errJoinFull
		}
		digest, err := DeclarationDigest(decl)
		if err != nil {
			// Not encodable in the one payload encoding: no opening can name it, so it stays closed.
			d.routes[decl.Lease] = declaredRoute{revision: decl.Revision}
			return nil
		}
		d.routes[decl.Lease] = declaredRoute{revision: decl.Revision, open: true, consumer: dec.Consumer, port: dec.Port, expiry: decl.Expiry, digest: digest}
	case dec.Recorded:
		// GC18: a closed decision is stored for a new lease too, so a withdrawal reaches the
		// join before an earlier opening can be applied (GJ1). Under the bound: a full join
		// answers 503 (GC16), it does not drop the withdrawal.
		if !seen && len(d.routes) >= maxDeclaredLeases {
			return errJoinFull
		}
		d.routes[decl.Lease] = declaredRoute{revision: decl.Revision}
	}
	return nil
}

var errJoinFull = errors.New("the join holds the maximum number of leases")

// CloseConsumer closes every open entry of a consumer that is taken out of the served set, and
// returns how many it closed. The revision of each entry stays, so an older opening cannot reopen
// a route. Only new declarations were refused before; this ends what is already open.
func (d *Declared) CloseConsumer(consumer [32]byte) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	closed := 0
	for lease, r := range d.routes {
		if r.open && r.consumer == consumer {
			r.open = false
			r.consumer = [32]byte{}
			d.routes[lease] = r
			closed++
		}
	}
	return closed
}

// Joined is the RouteSource the route builder reads. It passes the chain's view
// of a group through, but keeps only the leases whose latest applied declaration
// is open, still in force at the view's block (expiry after the block), and
// on the endpoint the Agent published for it.
type Joined struct {
	inner    RouteSource
	declared *Declared
}

var errJoinNeedsSources = errors.New("joined source needs a chain source and a declared set")

// NewJoined wraps a chain source with the caller's decisions.
func NewJoined(inner RouteSource, declared *Declared) (*Joined, error) {
	if inner == nil || declared == nil {
		return nil, errJoinNeedsSources
	}
	return &Joined{inner: inner, declared: declared}, nil
}

// FinalizedView implements RouteSource. A read error or an unknown group is
// returned as the inner source returned it, so the route builder's fail-closed
// rules still apply.
func (j *Joined) FinalizedView(ctx context.Context, consumer, commitment [32]byte) (FinalizedView, bool, error) {
	view, found, err := j.inner.FinalizedView(ctx, consumer, commitment)
	if err != nil || !found {
		return view, found, err
	}
	j.declared.mu.Lock()
	defer j.declared.mu.Unlock()
	kept := make(map[uint64]Target, len(view.Targets))
	for lease, t := range view.Targets {
		r, ok := j.declared.routes[lease]
		// No record in the view (no verified, live record at this head) opens nothing.
		if !ok || !r.open || r.expiry <= view.Number {
			continue
		}
		// A version 1 record names no container: it opens nothing. The declared port C
		// must be the record's container_port (ADR-069 Amendment 5 §4).
		if t.ContainerPort == 0 {
			j.declared.noteOnce(lease, "version1", "gateway: lease %d has no route: its endpoint record names no container port (version 1)", lease)
			continue
		}
		if r.port != t.ContainerPort {
			j.declared.noteOnce(lease, "port", "gateway: lease %d has no route: its record's container port %d is not the declared port %d", lease, t.ContainerPort, r.port)
			continue
		}
		t.Digest = r.digest
		kept[lease] = t
	}
	view.Targets = kept
	j.declared.expire(view.Number)
	return view, true, nil
}

// expire closes the open routes whose declaration ended at or before block, and
// drops their endpoint and expiry. The revision floor stays: an older revision
// can outlive a newer withdrawal, so the floor is what keeps GJ1 true (GJ4).
// Callers hold d.mu.
func (d *Declared) expire(block uint64) {
	for lease, r := range d.routes {
		if r.open && r.expiry <= block {
			d.routes[lease] = declaredRoute{revision: r.revision}
		}
	}
}
