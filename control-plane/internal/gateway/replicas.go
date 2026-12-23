package gateway

import "context"

// ReplicaSource is where a gateway learns a group's lease ids. The chain
// reader (gatewaychain.Replicas) satisfies it. The
// registry shape is ADR-069 open question 1, so the gateway depends only on
// this interface, not on a pallet.
type ReplicaSource interface {
	// ReplicaLeases reads the group that consumer placed under commitment. The
	// consumer is part of the key: a commitment alone does not name one group.
	ReplicaLeases(ctx context.Context, consumer, commitment [32]byte) ([]uint64, bool, error)
}

// LoadGroup reads a group's lease ids from src. It refuses an unknown group,
// so a route is never built from nothing.
func LoadGroup(ctx context.Context, src ReplicaSource, consumer, commitment [32]byte) ([]uint64, error) {
	leases, found, err := src.ReplicaLeases(ctx, consumer, commitment)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrUnknownGroup
	}
	return leases, nil
}
