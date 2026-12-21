package mailbox

import (
	"errors"
	"sort"
	"sync"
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
// The mailbox is not a source of truth for versions. The Agent's persisted
// last-applied version is the one that decides replay; this store only keeps
// the newest pending update per (lease, secret) so a late Agent fetches the
// latest.

// MaxSecretUpdateBytes bounds one stored SecretUpdate (ADR-051 Q2: one 64 KiB
// value plus framing, inside the 256 KiB envelope bound).
const MaxSecretUpdateBytes = 256 * 1024

// MaxSecretsPerLease is ADR-051 Q2's limit on distinct secrets per lease.
const MaxSecretsPerLease = 16

var (
	// ErrUpdateStale reports a PUT whose version is not strictly greater than
	// the pending version it would replace.
	ErrUpdateStale = errors.New("mailbox: secret update version is not newer than the pending one")
	// ErrTooManySecrets reports a PUT that would exceed MaxSecretsPerLease.
	ErrTooManySecrets = errors.New("mailbox: lease already holds the maximum number of secrets")
	// ErrUpdateTooLarge reports an update beyond MaxSecretUpdateBytes.
	ErrUpdateTooLarge = errors.New("mailbox: secret update exceeds the size bound")
)

type secretKey struct {
	leaseID  uint64
	secretID [32]byte
}

type pendingUpdate struct {
	version       uint64
	notAfterBlock uint64
	tsiSignature  []byte
	envelope      []byte
}

// PendingSecretUpdate is what the Agent pulls: the version, the deadline, the
// composite TSI signature and the sealed envelope, exactly as the tenant sent
// them. The mailbox never edits any of them.
type PendingSecretUpdate struct {
	Version       uint64
	NotAfterBlock uint64
	TSISignature  []byte
	Envelope      []byte
}

// SecretUpdateStore holds the newest pending update per (lease, secret).
type SecretUpdateStore struct {
	mu      sync.Mutex
	updates map[secretKey]pendingUpdate
}

// NewSecretUpdateStore returns an empty store.
func NewSecretUpdateStore() *SecretUpdateStore {
	return &SecretUpdateStore{updates: map[secretKey]pendingUpdate{}}
}

// Put stores body as the pending update for (leaseID, secretID) at version.
// It refuses a version that is not strictly greater than the one held, a body
// over the size bound, and a new secret beyond the per-lease count.
func (s *SecretUpdateStore) Put(leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, tsiSignature, envelope []byte) error {
	if len(envelope) > MaxSecretUpdateBytes {
		return ErrUpdateTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := secretKey{leaseID: leaseID, secretID: secretID}
	if held, ok := s.updates[key]; ok {
		if version <= held.version {
			return ErrUpdateStale
		}
	} else if s.countLocked(leaseID) >= MaxSecretsPerLease {
		return ErrTooManySecrets
	}
	s.updates[key] = pendingUpdate{
		version:       version,
		notAfterBlock: notAfterBlock,
		tsiSignature:  append([]byte(nil), tsiSignature...),
		envelope:      append([]byte(nil), envelope...),
	}
	return nil
}

// Get returns a copy of the pending update for (leaseID, secretID), and whether
// one is held.
func (s *SecretUpdateStore) Get(leaseID uint64, secretID [32]byte) (PendingSecretUpdate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.updates[secretKey{leaseID: leaseID, secretID: secretID}]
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
	for key := range s.updates {
		if key.leaseID == leaseID {
			delete(s.updates, key)
		}
	}
}

// LeaseIDs returns every lease with a pending update, sorted.
func (s *SecretUpdateStore) LeaseIDs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[uint64]bool{}
	for key := range s.updates {
		seen[key.leaseID] = true
	}
	ids := make([]uint64, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// countLocked counts distinct secrets held for leaseID. Caller holds s.mu.
func (s *SecretUpdateStore) countLocked(leaseID uint64) int {
	n := 0
	for key := range s.updates {
		if key.leaseID == leaseID {
			n++
		}
	}
	return n
}
