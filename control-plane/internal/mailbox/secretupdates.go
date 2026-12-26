package mailbox

import (
	"errors"
	"sort"
	"sync"

	"github.com/openinfra/network/internal/compositesig"
)

// ADR-051 §4 (Stage 2) holding area for signed SecretUpdates. The mailbox
// stores each update's bytes and holds back nothing else: it does not open the
// envelope and does not verify the TSI signature, because the TSI public key
// lives inside the sealed spec, which the mailbox cannot read. The Agent checks
// the signature, the deadline and the version (secretupdate.Accept) before it
// opens anything. This store only refuses what it can judge from its own
// state: a version that is not strictly newer than the one it holds, and the
// size and count bounds.
//
// What it holds is bounded and does not outlive its use: the number of leases
// and the total bytes are capped store-wide, one lease and one consumer account
// each have a share of the bytes, and the sweep drops the updates of a lease
// that is over and those whose not_after block has passed.
//
// The mailbox is not a source of truth for versions. The Agent's persisted
// last-applied version is the one that decides replay; this store only keeps
// the newest pending update per (lease, secret) so a late Agent fetches the
// latest.

// MaxSecretUpdateBytes bounds one stored SecretUpdate (ADR-051 Q2: one 64 KiB
// value plus framing, inside the 256 KiB envelope bound).
const MaxSecretUpdateBytes = 256 * 1024

// MaxSecretsPerLease is ADR-051 Q2's limit on distinct secrets per lease.
const MaxSecretsPerLease = 16

// MaxSecretValueBytes is ADR-051 Q2's bound on one secret value. The same figure
// as tenantsecrets.MaxSecretBytes, which a test of that package checks.
const MaxSecretValueBytes = 64 * 1024

// The default store-wide bounds: the leases with a pending update, and the bytes
// of envelopes and TSI signatures held for all of them.
const (
	DefaultMaxSecretLeases = 1024
	DefaultMaxSecretBytes  = 144 << 20
	// DefaultMaxSecretBytesPerConsumer is one consumer account's share.
	DefaultMaxSecretBytesPerConsumer = 18 << 20
)

// secretLeaseShare is how many times the average (the byte bound divided by the
// lease bound) one lease may hold.
const secretLeaseShare = 8

var (
	// ErrUpdateStale reports a PUT whose version is not strictly greater than
	// the pending version it would replace.
	ErrUpdateStale = errors.New("mailbox: secret update version is not newer than the pending one")
	// ErrTooManySecrets reports a PUT that would exceed MaxSecretsPerLease.
	ErrTooManySecrets = errors.New("mailbox: lease already holds the maximum number of secrets")
	// ErrUpdateTooLarge reports an update beyond MaxSecretUpdateBytes.
	ErrUpdateTooLarge = errors.New("mailbox: secret update exceeds the size bound")
	// ErrSecretStoreFull reports a PUT beyond a store-wide bound.
	ErrSecretStoreFull = errors.New("mailbox: the secret update store is full")
	// ErrSecretShare reports a PUT beyond the share of its lease or of its
	// consumer account.
	ErrSecretShare = errors.New("mailbox: the lease or its consumer already holds its share of secret update bytes")
)

type pendingUpdate struct {
	version       uint64
	notAfterBlock uint64
	tsiSignature  []byte
	envelope      []byte
	// signer is the key the update was put under (ADR-045 Amendment 12).
	signer [32]byte
}

// size is what the update counts for against the store's byte bound.
func (u pendingUpdate) size() int { return len(u.envelope) + len(u.tsiSignature) }

// PendingSecretUpdate is what the Agent pulls: the version, the deadline, the
// composite TSI signature and the sealed envelope, exactly as the tenant sent
// them. The mailbox never edits any of them.
type PendingSecretUpdate struct {
	Version       uint64
	NotAfterBlock uint64
	TSISignature  []byte
	Envelope      []byte
}

// heldSecrets are the pending updates of one lease.
type heldSecrets struct {
	consumer [32]byte
	bytes    int
	updates  map[[32]byte]pendingUpdate
}

// SecretUpdateStore holds the newest pending update per (lease, secret).
type SecretUpdateStore struct {
	mu             sync.Mutex
	maxLeases      int
	maxBytes       int
	maxPerLease    int
	maxPerConsumer int
	bytes          int
	perConsumer    map[[32]byte]int
	// leases never holds a lease with no update, so len(leases) is the lease count.
	leases map[uint64]*heldSecrets
}

// NewSecretUpdateStore returns an empty store with the default bounds.
func NewSecretUpdateStore() *SecretUpdateStore {
	return newSecretUpdateStore(DefaultMaxSecretLeases, DefaultMaxSecretBytes, DefaultMaxSecretBytesPerConsumer)
}

// newSecretUpdateStore builds a store with these bounds. The share of one lease
// follows from them. Neither share is ever below a lease's full allowance under
// ADR-051 Q2 (MaxSecretsPerLease values of the largest size), so a lease within
// it can always rotate every one of its secrets.
func newSecretUpdateStore(maxLeases, maxBytes, maxPerConsumer int) *SecretUpdateStore {
	allowance := MaxSecretsPerLease * (MinEnvelopeBytes + MaxSecretValueBytes + compositesig.Composite87.SignatureSize())
	return &SecretUpdateStore{
		maxLeases:      maxLeases,
		maxBytes:       maxBytes,
		maxPerLease:    max(secretLeaseShare*(maxBytes/maxLeases), allowance),
		maxPerConsumer: max(maxPerConsumer, allowance),
		perConsumer:    map[[32]byte]int{},
		leases:         map[uint64]*heldSecrets{},
	}
}

// Put stores body as the pending update for (leaseID, secretID) at version;
// consumer is the lease's. It refuses a version that is not strictly greater
// than the one held, a body over the size bound, a new secret beyond the
// per-lease count, and anything that would take the lease, the consumer or the
// store past its bound. A refused Put leaves the store as it was.
func (s *SecretUpdateStore) Put(leaseID uint64, consumer [32]byte, secretID [32]byte, version, notAfterBlock uint64, tsiSignature, envelope []byte) error {
	return s.PutFor(leaseID, consumer, [32]byte{}, secretID, version, notAfterBlock, tsiSignature, envelope)
}

// PutFor is Put for an update signed by signer (ADR-045 Amendment 12). An update held under another key, which the
// account has since replaced, is replaced whatever its version, and the account's other updates under that key are dropped when the new one would
// not fit beside them: the replaced key cannot block the new one, and what does not get in its way stays.
func (s *SecretUpdateStore) PutFor(leaseID uint64, consumer, signer [32]byte, secretID [32]byte, version, notAfterBlock uint64, tsiSignature, envelope []byte) error {
	if len(envelope) > MaxSecretUpdateBytes {
		return ErrUpdateTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lease := s.leases[leaseID]
	if lease == nil {
		lease = &heldSecrets{consumer: consumer, updates: map[[32]byte]pendingUpdate{}}
	}
	held, ok := lease.updates[secretID]
	if ok && held.signer == signer && version <= held.version {
		return ErrUpdateStale
	}
	size := len(envelope) + len(tsiSignature)
	if err := s.roomLocked(lease, held, ok, size, replacedShare{}); err != nil {
		// The updates left by a replaced key give their places up, but only when the new update needs them.
		replaced := s.replacedLocked(lease, signer, secretID)
		if err := s.roomLocked(lease, held, ok, size, replaced); err != nil {
			return err
		}
		s.dropReplacedLocked(lease.consumer, signer, leaseID, secretID)
	}
	grown := size - held.size()
	lease.updates[secretID] = pendingUpdate{
		version:       version,
		notAfterBlock: notAfterBlock,
		tsiSignature:  append([]byte(nil), tsiSignature...),
		envelope:      append([]byte(nil), envelope...),
		signer:        signer,
	}
	s.leases[leaseID] = lease
	lease.bytes += grown
	s.perConsumer[lease.consumer] += grown
	s.bytes += grown
	return nil
}

// replacedShare is what the updates of a consumer's replaced key hold, the one being replaced left out: those of the
// lease that is written, and those of all the consumer's leases.
type replacedShare struct {
	leaseUpdates, leaseBytes int
	leases, bytes            int
}

// roomLocked says whether an update of size bytes fits in lease in place of held (ok: one is held), once the
// updates of freed are gone. Caller holds s.mu.
func (s *SecretUpdateStore) roomLocked(lease *heldSecrets, held pendingUpdate, ok bool, size int, freed replacedShare) error {
	grown := size - held.size()
	switch {
	case !ok && len(lease.updates)-freed.leaseUpdates >= MaxSecretsPerLease:
		return ErrTooManySecrets
	case len(lease.updates) == 0 && len(s.leases)-freed.leases >= s.maxLeases:
		return ErrSecretStoreFull
	case lease.bytes-freed.leaseBytes+grown > s.maxPerLease,
		s.perConsumer[lease.consumer]-freed.bytes+grown > s.maxPerConsumer:
		return ErrSecretShare
	case s.bytes-freed.bytes+grown > s.maxBytes:
		return ErrSecretStoreFull
	}
	return nil
}

// replacedLocked counts what dropReplacedLocked would free. Caller holds s.mu.
func (s *SecretUpdateStore) replacedLocked(written *heldSecrets, signer, secretID [32]byte) replacedShare {
	var freed replacedShare
	for _, lease := range s.leases {
		if lease.consumer != written.consumer {
			continue
		}
		updates := 0
		for id, held := range lease.updates {
			if held.signer == signer || (lease == written && id == secretID) {
				continue
			}
			updates++
			freed.bytes += held.size()
			if lease == written {
				freed.leaseUpdates++
				freed.leaseBytes += held.size()
			}
		}
		if lease != written && updates == len(lease.updates) {
			freed.leases++
		}
	}
	return freed
}

// dropReplacedLocked drops every update of consumer held under another key than signer, except the one at
// (leaseID, secretID), which the caller replaces. Caller holds s.mu.
func (s *SecretUpdateStore) dropReplacedLocked(consumer, signer [32]byte, leaseID uint64, secretID [32]byte) {
	for id, lease := range s.leases {
		if lease.consumer != consumer {
			continue
		}
		for sid, held := range lease.updates {
			if held.signer == signer || (id == leaseID && sid == secretID) {
				continue
			}
			s.releaseLocked(lease, held.size())
			delete(lease.updates, sid)
		}
		if len(lease.updates) == 0 && id != leaseID {
			delete(s.leases, id)
		}
	}
}

// Get returns a copy of the pending update for (leaseID, secretID), and whether
// one is held.
func (s *SecretUpdateStore) Get(leaseID uint64, secretID [32]byte) (PendingSecretUpdate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lease := s.leases[leaseID]
	if lease == nil {
		return PendingSecretUpdate{}, false
	}
	held, ok := lease.updates[secretID]
	if !ok {
		return PendingSecretUpdate{}, false
	}
	return PendingSecretUpdate{
		Version:       held.version,
		NotAfterBlock: held.notAfterBlock,
		TSISignature:  append([]byte(nil), held.tsiSignature...),
		Envelope:      append([]byte(nil), held.envelope...),
	}, true
}

// DeleteLease removes every pending update for leaseID. It is idempotent, and
// is called when the lease ends (ADR-051 §5).
func (s *SecretUpdateStore) DeleteLease(leaseID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lease := s.leases[leaseID]; lease != nil {
		s.releaseLocked(lease, lease.bytes)
		delete(s.leases, leaseID)
	}
}

// DeleteExpired removes every pending update whose not_after block is below
// head, the finalized head, and returns how many it removed.
func (s *SecretUpdateStore) DeleteExpired(head uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for leaseID, lease := range s.leases {
		for secretID, held := range lease.updates {
			if held.notAfterBlock < head {
				s.releaseLocked(lease, held.size())
				delete(lease.updates, secretID)
				removed++
			}
		}
		if len(lease.updates) == 0 {
			delete(s.leases, leaseID)
		}
	}
	return removed
}

// releaseLocked gives size bytes of a lease back. Caller holds s.mu.
func (s *SecretUpdateStore) releaseLocked(lease *heldSecrets, size int) {
	lease.bytes -= size
	s.bytes -= size
	if s.perConsumer[lease.consumer] -= size; s.perConsumer[lease.consumer] <= 0 {
		delete(s.perConsumer, lease.consumer)
	}
}

// LeaseIDs returns every lease with a pending update, sorted.
func (s *SecretUpdateStore) LeaseIDs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.leases))
	for id := range s.leases {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}
