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
// What it holds is bounded and does not outlive its use: the number of leases
// and the total bytes are capped store-wide, and the sweep drops the updates of
// a lease that is over and those whose not_after block has passed.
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

// The default store-wide bounds: the leases with a pending update, and the bytes
// of envelopes and TSI signatures held for all of them.
const (
	DefaultMaxSecretLeases = 1024
	DefaultMaxSecretBytes  = 64 << 20
)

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
)

type pendingUpdate struct {
	version       uint64
	notAfterBlock uint64
	tsiSignature  []byte
	envelope      []byte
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

// SecretUpdateStore holds the newest pending update per (lease, secret).
type SecretUpdateStore struct {
	mu        sync.Mutex
	maxLeases int
	maxBytes  int
	bytes     int
	// leases never holds an empty inner map, so len(leases) is the lease count.
	leases map[uint64]map[[32]byte]pendingUpdate
}

// NewSecretUpdateStore returns an empty store with the default bounds.
func NewSecretUpdateStore() *SecretUpdateStore {
	return newSecretUpdateStore(DefaultMaxSecretLeases, DefaultMaxSecretBytes)
}

func newSecretUpdateStore(maxLeases, maxBytes int) *SecretUpdateStore {
	return &SecretUpdateStore{maxLeases: maxLeases, maxBytes: maxBytes, leases: map[uint64]map[[32]byte]pendingUpdate{}}
}

// Put stores body as the pending update for (leaseID, secretID) at version.
// It refuses a version that is not strictly greater than the one held, a body
// over the size bound, a new secret beyond the per-lease count, and anything
// that would take the store past its bound on leases or bytes. A refused Put
// leaves the store as it was.
func (s *SecretUpdateStore) Put(leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, tsiSignature, envelope []byte) error {
	if len(envelope) > MaxSecretUpdateBytes {
		return ErrUpdateTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	secrets := s.leases[leaseID]
	held, ok := secrets[secretID]
	switch {
	case ok && version <= held.version:
		return ErrUpdateStale
	case !ok && len(secrets) >= MaxSecretsPerLease:
		return ErrTooManySecrets
	case secrets == nil && len(s.leases) >= s.maxLeases:
		return ErrSecretStoreFull
	}
	total := s.bytes - held.size() + len(envelope) + len(tsiSignature)
	if total > s.maxBytes {
		return ErrSecretStoreFull
	}
	if secrets == nil {
		secrets = map[[32]byte]pendingUpdate{}
		s.leases[leaseID] = secrets
	}
	secrets[secretID] = pendingUpdate{
		version:       version,
		notAfterBlock: notAfterBlock,
		tsiSignature:  append([]byte(nil), tsiSignature...),
		envelope:      append([]byte(nil), envelope...),
	}
	s.bytes = total
	return nil
}

// Get returns a copy of the pending update for (leaseID, secretID), and whether
// one is held.
func (s *SecretUpdateStore) Get(leaseID uint64, secretID [32]byte) (PendingSecretUpdate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.leases[leaseID][secretID]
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
	for _, held := range s.leases[leaseID] {
		s.bytes -= held.size()
	}
	delete(s.leases, leaseID)
}

// DeleteExpired removes every pending update whose not_after block is below
// head, the finalized head, and returns how many it removed.
func (s *SecretUpdateStore) DeleteExpired(head uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for leaseID, secrets := range s.leases {
		for secretID, held := range secrets {
			if held.notAfterBlock < head {
				s.bytes -= held.size()
				delete(secrets, secretID)
				removed++
			}
		}
		if len(secrets) == 0 {
			delete(s.leases, leaseID)
		}
	}
	return removed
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
