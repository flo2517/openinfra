package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
)

// LeaseFacts is what the chain says about one lease at a finalized block.
type LeaseFacts struct {
	Active    bool
	Consumer  [32]byte // the lease's tenant account (Ed25519 half of its key)
	Published string   // host:port the Agent published for this lease (GR1)
}

// LeaseReader reads a lease at the finalized head. The pallet-backed reader is
// not built yet; tests use a double. found is false when the lease does not exist.
type LeaseReader interface {
	LeaseFacts(ctx context.Context, lease uint64) (facts LeaseFacts, found bool, err error)
}

// Decision is what the caller does with a route after one declaration.
type Decision struct {
	Open     bool   // true: route to Endpoint
	Endpoint string // host:port, set only when Open
	Reason   string // why the route is closed or refused, for the log
	// Recorded is true when a newer revision for (lease, gateway) was stored by
	// this call. The old route closes even when the new declaration is then
	// refused, so a withdrawal cannot be stopped by a refusal (GR6).
	Recorded bool
}

// ErrIngressDecision is returned when a declaration cannot be decided, for
// example because the chain read failed. The route is then not opened, and an
// open route ends at its own ttl.
var ErrIngressDecision = errors.New("ingress declaration could not be decided")

// IngressCaller applies one declaration: it binds the key to the lease's
// consumer, verifies the signature, records the revision before any listing
// check (GR6), and then opens or closes the route.
type IngressCaller struct {
	gateway    [32]byte
	ownGenesis [32]byte
	reader     LeaseReader
	store      *RevisionStore
}

// NewIngressCaller returns a caller for one gateway account on one chain, named
// by its genesis hash.
func NewIngressCaller(gateway, ownGenesis [32]byte, reader LeaseReader, store *RevisionStore) (*IngressCaller, error) {
	if reader == nil || store == nil {
		return nil, errors.New("ingress caller needs a lease reader and a revision store")
	}
	return &IngressCaller{gateway: gateway, ownGenesis: ownGenesis, reader: reader, store: store}, nil
}

// Decide runs the checks of ADR-069 Amendment 2 §3, in the order the amendment
// gives. Nothing is recorded before the key is bound to the lease and the
// signature verifies, so a forged or unbound declaration changes no state.
//
// A declaration names one gateway (GR6b). A newer revision for this gateway whose
// expiry has passed withdraws the route; a newer revision is recorded for the pair
// (lease, gateway) before the lease and expiry checks, so an older one cannot
// reopen the route.
func (c *IngressCaller) Decide(ctx context.Context, d IngressDeclaration, head uint64) (Decision, error) {
	// Writes that waited out their interval reach the disk first (review item 5).
	if err := c.store.FlushDue(); err != nil {
		log.Printf("gateway: revision store write failed: %v", err)
	}
	// GR8: a declaration for another chain opens nothing and records nothing.
	if d.Genesis != c.ownGenesis {
		return Decision{Reason: "the declaration is for another chain"}, ErrIngressRefused
	}

	recorded := false
	closed := func(reason string) (Decision, error) { return Decision{Reason: reason, Recorded: recorded}, nil }
	refused := func(reason string, err error) (Decision, error) {
		return Decision{Reason: reason, Recorded: recorded}, err
	}

	facts, found, err := c.reader.LeaseFacts(ctx, d.Lease)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %v", ErrIngressDecision, err)
	}
	if !found {
		return closed("lease does not exist at the finalized head")
	}

	// 1. The key's Ed25519 half is the lease's consumer account, read at finalized state.
	if len(d.CompositeKey) < 32 || !bytes.Equal(d.CompositeKey[:32], facts.Consumer[:]) {
		return refused("the key is not the lease's consumer", ErrIngressRefused)
	}
	// 2 and 3. Suffix and signature.
	if err := VerifyDeclaration(d); err != nil {
		return refused("declaration does not verify", err)
	}
	// The declaration names one gateway. One for another gateway is not ours.
	if d.Gateway != c.gateway {
		return refused("the declaration names another gateway", ErrIngressRefused)
	}
	// 6 (GR6). Recorded for the pair before the remaining checks.
	digest, err := d.Digest()
	if err != nil {
		return refused("declaration does not encode", err)
	}
	if err := c.store.Accept(d.Lease, c.gateway, d.Revision, digest); err != nil {
		return refused("revision is not newer than the last recorded, or the store is broken", err)
	}
	recorded = true
	// 4. The lease is Active at the finalized block.
	if !facts.Active {
		return closed("lease is not Active")
	}
	// 7. Expiry: a passed expiry withdraws the route; at most one day ahead.
	if d.Expiry <= head {
		return closed("declaration has expired or was withdrawn")
	}
	if d.Expiry-head > MaxIngressExpiryBlocks {
		return refused("expiry is further ahead than one day", ErrIngressRefused)
	}
	// GR1: the workload port is the one the Agent published for this lease.
	_, port, err := net.SplitHostPort(facts.Published)
	if err != nil {
		return refused("published endpoint does not parse", ErrIngressRefused)
	}
	// Range-checked before the conversion: 65537 must not become port 1 (review).
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || uint16(p) != d.Port {
		return refused("declared port is not the port published for this lease", ErrIngressRefused)
	}
	return Decision{Open: true, Endpoint: facts.Published, Recorded: recorded}, nil
}
