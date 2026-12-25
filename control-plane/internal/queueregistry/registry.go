// Package queueregistry is the queue node's admission check (ADR-073, policy
// amendment, Proposed). The chain commits to a queue: an owner and a
// queue_id_hash map to a commitment, a version and retired. The full policy (the owner's producers and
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
	"sync"

	"github.com/openinfra/network/pkg/tenantclient"
)

// Record is the on-chain entry of one owner's queue_id_hash.
type Record struct {
	Found      bool
	Commitment [32]byte
	// Version counts the commitment's updates on chain (update_commitment).
	Version uint32
	Retired bool
}

// Chain reads the registry at the finalized head. An error means the read
// failed, and the caller refuses.
type Chain interface {
	Queue(owner, queueIDHash [32]byte) (Record, error)
	FinalizedHeight() (uint64, error)
}

// Admitted is a queue the node has accepted, with the policy it runs under.
type Admitted struct {
	QueueID    []byte
	Policy     tenantclient.QueuePolicy
	Commitment [32]byte
	// Version is the chain's version of the commitment the check matched.
	Version uint32
	// ReplicaSet is the replica set commitment the check used. The node keeps
	// it so it can re-check the commitment without the owner.
	ReplicaSet [32]byte
	// AdmittedAt is the finalized height of the last successful check, the
	// admission's own check or its last renewal.
	AdmittedAt uint64
	// lapse holds the lapse, and its lock guards AdmittedAt too: requests and the sweep renew the admission at the
	// same time. A pointer, so the admission can be copied (its lapse state is shared by every copy).
	lapse *lapseState
}

// RenewEvery is how old, in finalized blocks, an admission gets before the
// node re-reads the chain and renews it. The renewal needs no owner.
const RenewEvery = 100

// LapseAfter is the age, in finalized blocks since the last successful check,
// at which an admission lapses for good if the chain still cannot be read.
// A read failure before this point keeps the admission and is retried.
const LapseAfter = 300

var (
	ErrUnknownQueue    = errors.New("queue is not in the registry")
	ErrRetired         = errors.New("queue is retired")
	ErrCommitment      = errors.New("policy and replica set do not match the on-chain commitment")
	ErrChainUnreadable = errors.New("the registry cannot be read; refusing")
	ErrLapsed          = errors.New("the admission has lapsed; the owner must re-admit")
	ErrPolicyVersion   = errors.New("the policy's version is not the chain's current version")
	ErrOlderPolicy     = errors.New("a newer policy is already installed for this queue; refusing the older one")
	ErrOtherOwner      = errors.New("this node already serves the queue id for another owner; refusing the second owner")
)

// Admit checks a policy the owner handed over. The owner must be the policy's
// owner, and the commitment is recomputed here from the queue id, the policy
// and the replica set hash, then compared with the chain.
func Admit(chain Chain, queueID []byte, policy tenantclient.QueuePolicy, replicaSet [32]byte) (*Admitted, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	idHash := tenantclient.QueueIDHash(policy.Owner, queueID)
	rec, err := chain.Queue(policy.Owner, idHash)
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
	return &Admitted{lapse: &lapseState{}, QueueID: append([]byte(nil), queueID...), Policy: policy, Commitment: commitment,
		Version: rec.Version, ReplicaSet: replicaSet, AdmittedAt: height}, nil
}

// Current returns nil while the admission holds.
//
// Once the last successful check is RenewEvery blocks old, Current re-reads the
// chain and renews the admission against the stored policy. Then:
//   - a changed commitment, a retired queue or an unknown queue lapses the
//     admission at once, for good;
//   - a read failure keeps the admission and is retried on the next call, until
//     LapseAfter blocks have passed since the last successful check, when it
//     lapses for good;
//   - an unreadable head refuses this call, since the age cannot be checked.
func (a *Admitted) Current(chain Chain) error {
	if err := a.lapsedErr(); err != nil {
		return err
	}
	height, err := chain.FinalizedHeight()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrChainUnreadable, err)
	}
	last := a.checkedAt()
	if height < last+RenewEvery {
		return nil
	}
	if err := a.renew(chain, height); err != nil {
		if errors.Is(err, ErrChainUnreadable) {
			if height >= last+LapseAfter {
				return a.setLapsed(fmt.Errorf("%w: no successful check since block %d", ErrLapsed, last))
			}
			return nil
		}
		return a.setLapsed(err)
	}
	return nil
}

// renew re-reads the queue record and compares its commitment with the stored
// policy. Only a read failure is ErrChainUnreadable; anything else is final.
func (a *Admitted) renew(chain Chain, height uint64) error {
	rec, err := chain.Queue(a.Policy.Owner, tenantclient.QueueIDHash(a.Policy.Owner, a.QueueID))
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
	if rec.Version != a.Version {
		return ErrPolicyVersion
	}
	if a.lapse != nil {
		a.lapse.mu.Lock()
		defer a.lapse.mu.Unlock()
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

// Lapsed reports whether the admission has lapsed for good: a refused renewal, or a long stretch without a
// successful check. A lapsed admission serves nothing, and its reader list must not be used for anything else.
func (a *Admitted) Lapsed() bool { return a.lapsedErr() != nil }

// lapseState is the lapse of one admission, under its own lock. err is set for good when the admission is refused
// for a reason that cannot recover on its own.
type lapseState struct {
	mu  sync.Mutex
	err error
}

func (a *Admitted) checkedAt() uint64 {
	if a.lapse != nil {
		a.lapse.mu.Lock()
		defer a.lapse.mu.Unlock()
	}
	return a.AdmittedAt
}

// An admission built as a literal (tests and harnesses only, not Admit) has no lapse state: it never lapses
// and cannot remember one.
func (a *Admitted) lapsedErr() error {
	if a.lapse == nil {
		return nil
	}
	a.lapse.mu.Lock()
	defer a.lapse.mu.Unlock()
	return a.lapse.err
}

func (a *Admitted) setLapsed(err error) error {
	if a.lapse == nil {
		return err
	}
	a.lapse.mu.Lock()
	defer a.lapse.mu.Unlock()
	a.lapse.err = err
	return err
}
