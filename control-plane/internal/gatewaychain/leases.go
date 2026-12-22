// Package gatewaychain connects the ADR-069 gateway to the chain. It reads through
// blockchainbridge and returns the gateway's own types, so the gateway package
// stays free of chain code.
package gatewaychain

import (
	"context"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
)

// LeaseChain is the finalized read of one lease. *blockchainbridge.Registrar
// satisfies it.
type LeaseChain interface {
	FinalizedLeaseFacts(ctx context.Context, lease uint64) (blockchainbridge.LeaseFacts, bool, error)
}

// Leases is a gateway.LeaseReader over the chain.
//
// Published is always empty here. The endpoint a provider publishes for a lease is
// in the gateway pallet's per-lease record, which reaches the chain with the
// gateway pallet's endpoint slice and not before. An empty Published makes the
// caller refuse every declaration (GR1), so until then the gateway routes nothing.
// That is the fail-closed answer, not a gap in the check.
type Leases struct {
	Chain LeaseChain
}

// LeaseFacts implements gateway.LeaseReader.
func (l Leases) LeaseFacts(ctx context.Context, lease uint64) (gateway.LeaseFacts, bool, error) {
	f, found, err := l.Chain.FinalizedLeaseFacts(ctx, lease)
	if err != nil || !found {
		return gateway.LeaseFacts{}, found, err
	}
	return gateway.LeaseFacts{Active: f.Active, Consumer: f.Consumer}, true, nil
}
