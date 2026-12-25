package queuestore

// WindowSettled reports whether no entry of [from, from+count) needs asking this round: each one this replica
// holds is already acked or dead for every consumer. An entry not held here needs no asking either, since a round writes only for held entries (QG211: a settled window is not asked again).
func (s *Store) WindowSettled(queueID []byte, producer [32]byte, consumers [][32]byte, from uint64, count int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, key := chainKey(queueID, producer)
	c := s.chains[key]
	for i := 0; i < count; i++ {
		seq := from + uint64(i)
		if c == nil || seq < c.firstSeq || seq > c.tipSeq {
			continue
		}
		for _, con := range consumers {
			st := s.leases[leaseKey{queue: qh, producer: producer, consumer: con, seq: seq}]
			if st == nil || (!st.acked && !st.dead) {
				return false
			}
		}
	}
	return true
}
