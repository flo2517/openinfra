// Package queueregistry is the queue node's admission check (ADR-073, policy
// amendment, Proposed). The chain commits to a queue: queue_id_hash maps to
// owner, commitment and retired. The full policy (the owner's producers and
// consumers, bounded and sorted) is not on chain; the owner hands it to the
// node, and the node accepts it only when the policy and the replica set hash
// to the commitment the chain holds at a finalized block.
//
// The node trusts the chain read, and refuses whenever that read fails.
package queueregistry

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/openinfra/network/pkg/tenantclient"
)

// Record is the on-chain entry for one queue_id_hash.
type Record struct {
	Found      bool
	Owner      [32]byte
	Commitment [32]byte
	Retired    bool
}

// Chain reads the registry at the finalized head. An error means the read
// failed, and the caller refuses.
type Chain interface {
	Queue(queueIDHash [32]byte) (Record, error)
	FinalizedHeight() (uint64, error)
}

// Admitted is a queue the node has accepted, with the policy it runs under.
type Admitted struct {
	QueueID    []byte
	Policy     tenantclient.QueuePolicy
	Commitment [32]byte
	// ReplicaSet is the replica set commitment the check used. The node keeps
	// it so it can re-check the commitment without the owner.
	ReplicaSet [32]byte
	// AdmittedAt is the finalized height of the last check, the admission's
	// own check or its last renewal.
	AdmittedAt uint64
}

// RenewEvery is how old, in finalized blocks, an admission gets before the
// node re-reads the chain and renews it (about 100 blocks, roughly 5 minutes).
// The renewal needs no owner: the node compares the chain's commitment with
// the policy it stored. The admission lapses only when that read fails or the
// commitment, or the queue's retired flag, no longer matches.
const RenewEvery = 100

var (
	ErrUnknownQueue    = errors.New("queue is not in the registry")
	ErrRetired         = errors.New("queue is retired")
	ErrCommitment      = errors.New("policy and replica set do not match the on-chain commitment")
	ErrChainUnreadable = errors.New("the registry cannot be read; refusing")
)

// Admit checks a policy the owner handed over. The owner must be the policy's
// owner, and the commitment is recomputed here from the queue id, the policy
// and the replica set hash, then compared with the chain.
func Admit(chain Chain, queueID []byte, policy tenantclient.QueuePolicy, replicaSet [32]byte) (*Admitted, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	idHash := tenantclient.QueueIDHash(policy.Owner, queueID)
	rec, err := chain.Queue(idHash)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrChainUnreadable, err)
	}
	if !rec.Found {
		return nil, ErrUnknownQueue
	}
	if rec.Retired {
		return nil, ErrRetired
	}
	ph, err := tenantclient.PolicyHash(policy)
	if err != nil {
		return nil, err
	}
	commitment := tenantclient.QueueCommitment(queueID, policy.Owner, replicaSet, ph)
	if commitment != rec.Commitment {
		return nil, ErrCommitment
	}
	height, err := chain.FinalizedHeight()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrChainUnreadable, err)
	}
	return &Admitted{QueueID: append([]byte(nil), queueID...), Policy: policy, Commitment: commitment,
		ReplicaSet: replicaSet, AdmittedAt: height}, nil
}

// Current returns nil while the admission holds. Once it is RenewEvery blocks
// old, Current re-reads the chain and renews it against the stored policy. It
// refuses when the chain cannot be read, when the queue is unknown or retired,
// or when the commitment no longer matches.
func (a *Admitted) Current(chain Chain) error {
	height, err := chain.FinalizedHeight()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrChainUnreadable, err)
	}
	if height < a.AdmittedAt+RenewEvery {
		return nil
	}
	rec, err := chain.Queue(tenantclient.QueueIDHash(a.Policy.Owner, a.QueueID))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrChainUnreadable, err)
	}
	if !rec.Found {
		return ErrUnknownQueue
	}
	if rec.Retired {
		return ErrRetired
	}
	ph, err := tenantclient.PolicyHash(a.Policy)
	if err != nil {
		return err
	}
	if tenantclient.QueueCommitment(a.QueueID, a.Policy.Owner, a.ReplicaSet, ph) != rec.Commitment {
		return ErrCommitment
	}
	a.AdmittedAt = height
	return nil
}

// AllowsProducer reports whether the composite public key is listed.
func (a *Admitted) AllowsProducer(compositePub []byte) bool {
	for _, p := range a.Policy.Producers {
		if bytes.Equal(p, compositePub) {
			return true
		}
	}
	return false
}

// AllowsConsumer reports whether the account is listed.
func (a *Admitted) AllowsConsumer(account [32]byte) bool {
	for _, c := range a.Policy.Consumers {
		if c == account {
			return true
		}
	}
	return false
}
