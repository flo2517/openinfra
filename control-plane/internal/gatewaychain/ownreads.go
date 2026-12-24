package gatewaychain

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// OwnPresentKey reads an account's present key at the finalized head the own-domain intake
// pinned (DN30). The head comes from the request's context, as for the lease reads.
func OwnPresentKey(chain RouteChain) gateway.OwnPresentKey {
	return func(ctx context.Context, account [32]byte) ([32]byte, error) {
		head, err := headFor(ctx)
		if err != nil {
			return [32]byte{}, err
		}
		return chain.PresentKeyAt(ctx, head, account)
	}
}

// LeasePorts reads a lease's declared container port (C) from its signed endpoint record
// (ADR-069 Amendment 5 §4), at the finalized head the intake pinned. The record is checked
// the way the route source checks it: its signature under the provider's present key, its
// window and its address. Any answer that is not a verified record makes the name wait.
type LeasePorts struct {
	Chain         RouteChain
	Records       RecordFetcher
	Genesis       [32]byte
	Now           func() time.Time
	AllowLoopback bool
}

// Port returns the lease's container port. found is false while the lease is not live at the
// head or no verified record is there yet. A version 1 record returns port 0.
func (p LeasePorts) Port(ctx context.Context, lease uint64) (uint16, bool, error) {
	head, err := headFor(ctx)
	if err != nil {
		return 0, false, err
	}
	number, err := p.Chain.HeaderNumberAt(ctx, head)
	if err != nil {
		return 0, false, err
	}
	facts, ok, err := p.Chain.FinalizedLeaseFactsAt(ctx, head, lease)
	if err != nil {
		return 0, false, err
	}
	if !ok || !facts.Active || number >= uint64(facts.End) {
		return 0, false, nil
	}
	present, err := p.Chain.PresentKeyAt(ctx, head, facts.Provider)
	if err != nil {
		return 0, false, err
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	key := ed25519.PublicKey(present[:])
	accept := func(wire []byte) (uint64, bool) {
		rec, err := gateway.VerifyLeaseRecord(wire, p.Genesis, facts.Provider, lease, key, now())
		if err != nil || gateway.CheckLeaseAddress(rec, p.AllowLoopback) != nil {
			return 0, false
		}
		return rec.SignedAt, true
	}
	wire, err := p.Records.Fetch(ctx, lease, number, accept)
	if err != nil {
		return 0, false, nil // no verifiable record yet: the name waits
	}
	rec, err := gateway.VerifyLeaseRecord(wire, p.Genesis, facts.Provider, lease, key, now())
	if err != nil {
		return 0, false, nil
	}
	return rec.ContainerPort, true, nil
}
