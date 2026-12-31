package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"sync"
)

// LeaseFacts is what the chain says about one lease at a finalized block.
type LeaseFacts struct {
	Active bool
	// Over is the clear answer that the finalized chain says the lease has ended. The
	// own-domain sweep ends a lease's names only on this answer (DN29).
	Over     bool
	Consumer [32]byte // the lease's tenant account
}

// LeaseReader reads a lease at the finalized head. The pallet-backed reader is
// not built yet; tests use a double. found is false when the lease does not exist.
type LeaseReader interface {
	LeaseFacts(ctx context.Context, lease uint64) (facts LeaseFacts, found bool, err error)
}

// Decision is what the caller does with a route after one declaration.
type Decision struct {
	Open   bool   // true: the route is open on Port, if the lease's signed record agrees
	Port   uint16 // the declared port, set only when Open
	Reason string // why the route is closed or refused, for the log
	// Recorded is true when a newer revision for (lease, gateway) was stored by
	// this call. The old route closes even when the new declaration is then
	// refused, so a withdrawal cannot be stopped by a refusal (GR6).
	Recorded bool
	// Consumer is the lease's consumer, set on an opening, so the join can close every open
	// entry of a consumer that is taken out of the served set.
	Consumer [32]byte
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
	// reads, when set, limits the chain reads this caller makes, under the share of readKey.
	reads   *ReadShare
	readKey [32]byte
	store   *RevisionStore
	// present reads the key that signs for an account at the head pinned to ctx, the lease's head.
	present OwnPresentKey
	// served is the set of consumers whose groups this gateway serves. An empty set
	// refuses every declaration; the zero account is never in it.
	servedMu sync.RWMutex
	served   map[[32]byte]bool
}

// SetServedConsumer names the one consumer of the replica group this gateway serves. Only
// the leases of that consumer can be declared, so the join and the revision store are
// filled by the group's own tenant and by no one else.
func (c *IngressCaller) SetServedConsumer(consumer [32]byte) {
	c.SetServedConsumers([][32]byte{consumer})
}

// SetServedConsumers replaces the set of consumers this gateway serves. A zero account is
// ignored. A lease of any other consumer is refused, before anything is stored.
func (c *IngressCaller) SetServedConsumers(consumers [][32]byte) {
	set := map[[32]byte]bool{}
	for _, consumer := range consumers {
		if consumer != ([32]byte{}) {
			set[consumer] = true
		}
	}
	c.servedMu.Lock()
	c.served = set
	c.servedMu.Unlock()
}

// StopServing takes one consumer out of the served set and leaves the others.
func (c *IngressCaller) StopServing(consumer [32]byte) {
	c.servedMu.Lock()
	defer c.servedMu.Unlock()
	set := map[[32]byte]bool{}
	for other := range c.served {
		if other != consumer {
			set[other] = true
		}
	}
	c.served = set
}

// serves reports whether the consumer is in the served set.
func (c *IngressCaller) serves(consumer [32]byte) bool {
	c.servedMu.RLock()
	defer c.servedMu.RUnlock()
	return consumer != ([32]byte{}) && c.served[consumer]
}

// NewIngressCaller returns a caller for one gateway account on one chain, named
// by its genesis hash. present reads the key in force of the lease's consumer.
func NewIngressCaller(gateway, ownGenesis [32]byte, reader LeaseReader, store *RevisionStore, present OwnPresentKey) (*IngressCaller, error) {
	if reader == nil || store == nil || present == nil {
		return nil, errors.New("ingress caller needs a lease reader, a revision store and a key reader")
	}
	return &IngressCaller{gateway: gateway, ownGenesis: ownGenesis, reader: reader, store: store, present: present}, nil
}

// floorID names the revision floor of one gateway under one signing key. The account's own key has the
// gateway's floor itself, so the floors stored before a key change stay; every later key has its own,
// so a revision a replaced key left never refuses the key in force.
func floorID(gateway, account, signer [32]byte) [32]byte {
	if signer == account {
		return gateway
	}
	h := sha256.New()
	h.Write([]byte("openinfra-ingress-floor-v1\x00"))
	h.Write(gateway[:])
	h.Write(signer[:])
	return [32]byte(h.Sum(nil))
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

	if c.reads != nil {
		release, err := c.reads.take(c.readKey)
		if err != nil {
			return Decision{}, fmt.Errorf("%w: %v", ErrIngressDecision, err)
		}
		defer release()
	}
	facts, found, err := c.reader.LeaseFacts(ctx, d.Lease)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %v", ErrIngressDecision, err)
	}
	if !found {
		return closed("lease does not exist at the finalized head")
	}

	// 1. The key's Ed25519 half is the key in force for the lease's consumer at the finalized head, the
	// same head as the lease (ADR-044 Amendment 10). A key the consumer has replaced is refused. The
	// chain holds the Ed25519 key only; the composite signature binds the other half to it below.
	present, err := c.present(ctx, facts.Consumer)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %v", ErrIngressDecision, err)
	}
	if len(d.CompositeKey) < 32 || !bytes.Equal(d.CompositeKey[:32], present[:]) {
		return refused("the key is not the key in force for the lease's consumer", ErrIngressRefused)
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
	// GC16: a lease of another consumer is refused before anything is stored, so no other
	// account can fill the join or the revision store.
	if !c.serves(facts.Consumer) {
		return refused("the lease is not in the group this gateway serves", ErrIngressRefused)
	}
	if err := c.store.Accept(d.Lease, floorID(c.gateway, facts.Consumer, present), d.Revision, digest); err != nil {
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
	// The port is not compared here: the endpoint is in the lease's signed record, which
	// only the join sees, at the same finalized head (ADR-069 Amendment 3). The join
	// opens the route only when the record's port is this one.
	return Decision{Open: true, Port: d.Port, Recorded: recorded, Consumer: facts.Consumer}, nil
}
