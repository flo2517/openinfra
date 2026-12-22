package queuequorum

import (
	"context"
	"errors"

	"github.com/openinfra/network/internal/queuestore"
)

// ErrReplicationDisabled is returned while replication is off. It is the
// default: a queue writes through the single-node store until the replication
// gate is switched on in configuration (ADR-070, ADR-071).
var ErrReplicationDisabled = errors.New("replication is disabled (off by default)")

// StoreNode runs the ADR-071 single-node store as one replica. It translates
// the store's errors into this package's errors, so the producer's rules
// (identical retry is an ack, a fork is refused) apply to real stores.
type StoreNode struct {
	NodeID string
	Store  *queuestore.Store
}

func (n *StoreNode) ID() string { return n.NodeID }

func (n *StoreNode) Append(_ context.Context, r Record) error {
	err := n.Store.Append(r.Entry, r.Signature, r.Ciphertext)
	switch {
	case errors.Is(err, queuestore.ErrAlreadyStored):
		return ErrAlreadyStored
	case errors.Is(err, queuestore.ErrFork):
		return ErrFork
	default:
		return err
	}
}

func (n *StoreNode) Tip(_ context.Context, queueID []byte, producer [32]byte) (uint64, error) {
	return n.Store.Tip(queueID, producer), nil
}

func (n *StoreNode) Fetch(_ context.Context, queueID []byte, producer [32]byte) ([]Record, error) {
	stored, err := n.Store.Chain(queueID, producer)
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(stored))
	for _, s := range stored {
		out = append(out, Record{Entry: s.Entry, Signature: s.Signature, Ciphertext: s.Ciphertext})
	}
	return out, nil
}

// NewReplicatedProducer builds the producer only when replication is enabled.
// With enabled false it returns ErrReplicationDisabled and no producer, so a
// caller cannot reach the quorum path by accident.
func NewReplicatedProducer(enabled bool, replicas []Replica, w int) (*Producer, error) {
	if !enabled {
		return nil, ErrReplicationDisabled
	}
	return NewProducer(replicas, w)
}
