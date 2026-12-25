package queuestore

import (
	"errors"

	"github.com/openinfra/network/internal/queueentry"
)

// ApplySettled records a state three providers agree on for one consumer and one sequence (ADR-084
// Amendment 5). It only writes when this replica holds the same entry and has no state for it yet: a state
// already held is never changed. It reports whether a state was written.
func (s *Store) ApplySettled(queueID []byte, producer, consumer [32]byte, sequence uint64, entryHash [32]byte, dead bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, key := chainKey(queueID, producer)
	c := s.chains[key]
	if c == nil || sequence < c.firstSeq || sequence > c.tipSeq {
		return false, ErrNotFound
	}
	stored, err := s.readLoc(c.locs[sequence-c.firstSeq])
	if err != nil {
		return false, err
	}
	got, err := queueentry.EntryHash(stored.Entry)
	if err != nil {
		return false, err
	}
	if got != entryHash {
		return false, errors.New("settled state names another entry than this replica holds")
	}
	lk := leaseKey{queue: qh, producer: producer, consumer: consumer, seq: sequence}
	st := s.leases[lk]
	if st == nil {
		st = &leaseState{}
	}
	if st.acked || st.dead {
		return false, nil
	}
	kind := leaseKindAcked
	if dead {
		kind = leaseKindDead
	}
	if err := s.writeLease(lk, kind, *st); err != nil {
		return false, err
	}
	return true, nil
}
