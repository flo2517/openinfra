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
		if s.freedElsewhere[freedKey{queue: qh, producer: producer, seq: seq}] {
			continue // rule 4: freed elsewhere counts as settled for the free, so the window needs no asking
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

// SkipSettledWindows moves *cursor past the windows of window sequences already settled here (WindowSettled),
// one window at a time, up to limit windows. It stops at the first window that needs asking, and wraps the cursor
// to first when it passes tip. It returns how many windows it crossed. It asks nobody.
func (s *Store) SkipSettledWindows(queueID []byte, producer [32]byte, consumers [][32]byte, cursor *uint64,
	tip, first uint64, window uint64, limit int) int {
	crossed := 0
	for crossed < limit {
		if *cursor < first || *cursor > tip {
			*cursor = first
		}
		count := window
		if tip-*cursor+1 < count {
			count = tip - *cursor + 1
		}
		if !s.WindowSettled(queueID, producer, consumers, *cursor, int(count)) {
			break
		}
		*cursor += count
		crossed++
	}
	return crossed
}
