package blockchainbridge

// Finalized reads for the ADR-069 gateway. Each read takes the finalized head as an
// argument, so a caller reads its records at one block. The group and lease decoders
// are the ones the chain's own records use (onchainreplicagroup.go, registrar.go);
// an undecodable value is an error, never a guess, and the gateway then fails closed.

import (
	"context"
	"fmt"
)

// ReadHead returns the finalized head as the RPC layer names it.
func (r *Registrar) ReadHead(ctx context.Context) (string, error) {
	return r.rpc.FinalizedHead(ctx)
}

// ReplicaLeasesAt returns the lease ids of the replica group that consumer placed
// under commitment, at the given finalized head. A commitment alone does not name a
// group: any account may use the same commitment, so the consumer is part of the key.
// found is false for a group the chain does not know.
func (r *Registrar) ReplicaLeasesAt(ctx context.Context, head string, consumer, commitment [32]byte) ([]uint64, bool, error) {
	value, found, err := r.rpc.Storage(ctx, ScheduledGroupStorageKey(consumer, commitment), head)
	if err != nil || !found {
		return nil, found, err
	}
	_, _, leases, err := decodeScheduledGroup(value)
	if err != nil {
		return nil, true, fmt.Errorf("ScheduledGroups[%x][%x]: %w", consumer, commitment, err)
	}
	return leases, true, nil
}

// LeaseFacts is what the chain says about one lease at one finalized block: its
// provider, its consumer (the tenant), its state, its end block, and the block the
// read was taken at. Active is the state alone; a lease is live only when it is
// Active and the block is before End (ADR-069 Amendment 3, reader rule 3).
type LeaseFacts struct {
	Provider    [32]byte
	Consumer    [32]byte
	Active      bool
	End         uint32
	BlockNumber uint64
}

// FinalizedLeaseFactsAt reads one lease at the given finalized head. found is false
// for a lease the chain does not know.
func (r *Registrar) FinalizedLeaseFactsAt(ctx context.Context, head string, lease uint64) (LeaseFacts, bool, error) {
	l, found, err := r.finalizedLeaseAt(ctx, head, lease)
	if err != nil || !found {
		return LeaseFacts{}, found, err
	}
	return LeaseFacts{
		Provider:    l.Provider,
		Consumer:    l.Consumer,
		Active:      l.State == leaseStateActive,
		End:         l.End,
		BlockNumber: l.FinalizedBlockNumber,
	}, true, nil
}
