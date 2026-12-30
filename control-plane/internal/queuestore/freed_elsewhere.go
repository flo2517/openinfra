package queuestore

// freedKey names one entry of one chain on this replica.
type freedKey struct {
	queue    string
	producer [32]byte
	seq      uint64
}

// MarkFreedElsewhere records that three providers say this entry is gone from their replicas (ADR-084
// Amendment 5, rule 4). It counts as settled for every consumer for the free only, and only once this
// replica's own retention has passed: Sweep then frees its segment. No consumer state is written for it.
// It reports whether the mark is new. The entry must be held here.
func (s *Store) MarkFreedElsewhere(queueID []byte, producer [32]byte, sequence uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, key := chainKey(queueID, producer)
	c := s.chains[key]
	if c == nil || sequence < c.firstSeq || sequence > c.tipSeq {
		return false, ErrNotFound
	}
	k := freedKey{queue: qh, producer: producer, seq: sequence}
	if s.freedElsewhere[k] {
		return false, nil
	}
	s.freedElsewhere[k] = true
	return true, nil
}

// IsFreedElsewhere reports whether MarkFreedElsewhere has marked the entry and it has not been freed yet.
func (s *Store) IsFreedElsewhere(queueID []byte, producer [32]byte, sequence uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, _ := chainKey(queueID, producer)
	return s.freedElsewhere[freedKey{queue: qh, producer: producer, seq: sequence}]
}
