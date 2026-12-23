// Package gatewaychain connects the ADR-069 gateway to the chain. It reads through
// blockchainbridge and returns the gateway's own types, so the gateway package
// stays free of chain code.
package gatewaychain

import (
	"context"
	"errors"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
)

// LeaseChain is the finalized read the gateway needs. Each read takes the head as
// an argument; the head comes from the intake's pinned context. *blockchainbridge.Registrar
// satisfies it (checked below, so a signature change breaks the build here).
type LeaseChain interface {
	FinalizedLeaseFactsAt(ctx context.Context, head string, lease uint64) (blockchainbridge.LeaseFacts, bool, error)
	ReplicaLeasesAt(ctx context.Context, head string, consumer, commitment [32]byte) ([]uint64, bool, error)
}

// ErrNoPinnedHead is returned when a read is asked for without the intake's pinned head.
var ErrNoPinnedHead = errors.New("no finalized head is pinned to this decision")

// Leases is a gateway.LeaseReader over the chain.
//
// Published is always empty here. The endpoint of a lease is not on chain: it is
// the signed off-chain record of ADR-069 Amendment 3, which has its own reader and
// is not built yet. An empty Published makes the caller refuse every declaration
// (GR1), so until then the gateway routes nothing. That is the fail-closed answer.
type Leases struct {
	Chain LeaseChain
}

var _ LeaseChain = (*blockchainbridge.Registrar)(nil)

// LeaseFacts implements gateway.LeaseReader. The intake's pinned head is read for the
// lease. Active is true only when the state is Active and the head is before the
// lease's end (reader rule 3 of Amendment 3): an Active lease past its end is not
// live.
func (l Leases) LeaseFacts(ctx context.Context, lease uint64) (gateway.LeaseFacts, bool, error) {
	head, err := headFor(ctx)
	if err != nil {
		return gateway.LeaseFacts{}, false, err
	}
	f, found, err := l.Chain.FinalizedLeaseFactsAt(ctx, head, lease)
	if err != nil || !found {
		return gateway.LeaseFacts{}, found, err
	}
	live := f.Active && f.BlockNumber < uint64(f.End)
	return gateway.LeaseFacts{Active: live, Consumer: f.Consumer}, true, nil
}

// Replicas is a gateway.ReplicaSource over the chain. It reads at the pinned head.
// call.
type Replicas struct {
	Chain LeaseChain
}

// ReplicaLeases implements gateway.ReplicaSource.
func (r Replicas) ReplicaLeases(ctx context.Context, consumer, commitment [32]byte) ([]uint64, bool, error) {
	head, err := headFor(ctx)
	if err != nil {
		return nil, false, err
	}
	return r.Chain.ReplicaLeasesAt(ctx, head, consumer, commitment)
}

// headFor returns the head the intake pinned to ctx, so one decision reads one block
// (GC3b). A reader that finds no pinned head refuses: it never reads a fresh block for
// a decision that was started elsewhere.
func headFor(ctx context.Context) (string, error) {
	if head, ok := gateway.PinnedHead(ctx); ok {
		return head, nil
	}
	return "", ErrNoPinnedHead
}
