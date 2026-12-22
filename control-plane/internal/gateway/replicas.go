package gateway

import "context"

// ReplicaSource is where a gateway learns a group's lease ids. The chain
// reader (blockchainbridge.Registrar.FinalizedReplicaLeases) satisfies it. The
// registry shape is ADR-069 open question 1, so the gateway depends only on
// this interface, not on a pallet.
type ReplicaSource interface {
	FinalizedReplicaLeases(ctx context.Context, commitment [32]byte) ([]uint64, bool, error)
}

// LoadGroup reads a group's lease ids from src. It refuses an unknown group,
// so a route is never built from nothing.
func LoadGroup(ctx context.Context, src ReplicaSource, commitment [32]byte) ([]uint64, error) {
	leases, found, err := src.FinalizedReplicaLeases(ctx, commitment)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrUnknownGroup
	}
	return leases, nil
}
