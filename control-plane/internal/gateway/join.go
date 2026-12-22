package gateway

import (
	"context"
	"errors"
	"sync"
)

// Declared joins the ingress caller to the route builder (ADR-069 Amendment 2).
// A lease appears here only while the caller has opened its route with a
// declaration that has not expired. The caller's decisions go in through Apply.
type Declared struct {
	mu   sync.Mutex
	open map[uint64]declaredRoute
}

type declaredRoute struct {
	endpoint string
	expiry   uint64
}

// NewDeclared returns an empty join: no lease routes until a declaration opens it.
func NewDeclared() *Declared {
	return &Declared{open: map[uint64]declaredRoute{}}
}

// Apply records one caller decision for the declaration that produced it.
//   - An open decision sets the lease's endpoint and expiry.
//   - A closed decision that recorded a newer revision removes the lease at
//     once. A refusal cannot stop a withdrawal (GR6).
//   - Any other refusal records nothing, so the state stays as it was.
func (d *Declared) Apply(decl IngressDeclaration, dec Decision) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case dec.Open:
		d.open[decl.Lease] = declaredRoute{endpoint: dec.Endpoint, expiry: decl.Expiry}
	case dec.Recorded:
		delete(d.open, decl.Lease)
	}
}

// Joined is the RouteSource the route builder reads. It passes the chain's view
// of a group through, but keeps only the leases the caller has opened, whose
// declaration is still in force at the view's block (expiry after the block),
// and whose chain endpoint is the one the Agent published for the declaration.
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
func (j *Joined) FinalizedView(ctx context.Context, commitment [32]byte) (FinalizedView, bool, error) {
	view, found, err := j.inner.FinalizedView(ctx, commitment)
	if err != nil || !found {
		return view, found, err
	}
	j.declared.mu.Lock()
	defer j.declared.mu.Unlock()
	kept := make(map[uint64]Target, len(view.Targets))
	for lease, t := range view.Targets {
		r, ok := j.declared.open[lease]
		if !ok || r.expiry <= view.Number || r.endpoint != t.Endpoint {
			continue
		}
		kept[lease] = t
	}
	view.Targets = kept
	return view, true, nil
}
