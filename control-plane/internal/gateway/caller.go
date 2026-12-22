package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
)

// MaxIngressExpiryBlocks bounds how far ahead a declaration may expire: one day
// of 3 s blocks (ADR-069 Amendment 2 §2, field 9). A gateway that lost its disk
// has no revision record, so this bounds the replay window it cannot close.
const MaxIngressExpiryBlocks = 28800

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
}

// ErrIngressDecision is returned when a declaration cannot be decided, for
// example because the chain read failed. The route is then not opened, and an
// open route ends at its own ttl.
var ErrIngressDecision = errors.New("ingress declaration could not be decided")

// IngressCaller applies one declaration: it binds the key to the lease's
// consumer, verifies the signature, records the revision before any listing
// check (GR6), and then opens or closes the route.
type IngressCaller struct {
	gateway [32]byte
	reader  LeaseReader
	store   *RevisionStore
}

// NewIngressCaller returns a caller for one gateway account.
func NewIngressCaller(gateway [32]byte, reader LeaseReader, store *RevisionStore) (*IngressCaller, error) {
	if reader == nil || store == nil {
		return nil, errors.New("ingress caller needs a lease reader and a revision store")
	}
	return &IngressCaller{gateway: gateway, reader: reader, store: store}, nil
}

// Decide runs the checks of ADR-069 Amendment 2 §3 in the order the amendment
// gives. Nothing is recorded before the key is bound to the lease and the
// signature verifies, so a forged or unbound declaration changes no state.
func (c *IngressCaller) Decide(ctx context.Context, d IngressDeclaration, head uint64) (Decision, error) {
	closed := func(reason string) (Decision, error) { return Decision{Reason: reason}, nil }

	facts, found, err := c.reader.LeaseFacts(ctx, d.Lease)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %v", ErrIngressDecision, err)
	}
	if !found {
		return closed("lease does not exist at the finalized head")
	}

	// 1. The key's Ed25519 half is the lease's consumer account, read at finalized state.
	if len(d.CompositeKey) < 32 || !bytes.Equal(d.CompositeKey[:32], facts.Consumer[:]) {
		return Decision{Reason: "the key is not the lease's consumer"}, ErrIngressRefused
	}
	// 2 and 3. Suffix and signature.
	if err := VerifyDeclaration(d); err != nil {
		return Decision{Reason: "declaration does not verify"}, err
	}
	// 6 (recorded now, GR6). An older or equal revision is refused, and the
	// route is left as it is: an older declaration cannot change a route.
	if err := c.store.Accept(d.Lease, d.Revision); err != nil {
		return Decision{Reason: "revision is not newer than the last recorded"}, err
	}
	// 4. The lease is Active at the finalized block.
	if !facts.Active {
		return closed("lease is not Active")
	}
	// 5. This gateway is listed. A newer revision that does not list it closes the route.
	if !d.Listed(c.gateway) {
		return closed("this gateway is not listed in the newest revision")
	}
	// 7. Expiry: in the future, and at most one day ahead.
	if d.Expiry <= head {
		return closed("declaration has expired")
	}
	if d.Expiry-head > MaxIngressExpiryBlocks {
		return Decision{Reason: "expiry is further ahead than one day"}, ErrIngressRefused
	}
	// GR1: the workload port is the one the Agent published for this lease.
	_, port, err := net.SplitHostPort(facts.Published)
	if err != nil {
		return Decision{Reason: "published endpoint does not parse"}, ErrIngressRefused
	}
	p, err := strconv.Atoi(port)
	if err != nil || uint16(p) != d.Port {
		return Decision{Reason: "declared port is not the port published for this lease"}, ErrIngressRefused
	}
	return Decision{Open: true, Endpoint: facts.Published}, nil
}
