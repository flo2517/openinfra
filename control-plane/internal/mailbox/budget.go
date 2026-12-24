package mailbox

import "errors"

// The mailbox keeps everything in memory, and each store has its own bounds.
// The byte budget is the bound on all of them together: a PUT is admitted only
// if the bytes already held plus its own fit in it. It covers the envelopes, the
// image-layers and log-grant parts, the secret updates, the snapshot orders and
// the peer records. The endpoint and lease endpoint records are not counted:
// their number and size bound them to a few MiB.

// DefaultMaxHeldBytes is the default byte budget.
const DefaultMaxHeldBytes = 512 << 20

// ErrByteBudget reports a PUT that does not fit in the byte budget.
var ErrByteBudget = errors.New("mailbox: the mailbox's byte budget is reached")

// ConfigureByteBudget sets the byte budget shared by the stores. Call it before
// the server serves.
func (s *Server) ConfigureByteBudget(maxBytes int) error {
	if maxBytes < 1 {
		return errors.New("mailbox: the byte budget must be at least 1")
	}
	s.maxHeld = maxBytes
	return nil
}

// admit runs put if size more bytes fit in the budget. Admissions are serialised,
// so two PUTs cannot both take the last free bytes. A replacement counts in full:
// what it replaces is given back only once it is stored.
func (s *Server) admit(size int, put func() error) error {
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	if size > s.maxHeld-s.heldBytes() {
		return ErrByteBudget
	}
	return put()
}

// heldBytes is what the counted stores hold.
func (s *Server) heldBytes() int {
	total := s.store.Bytes() + s.secrets.Bytes()
	for _, parts := range []*LayersStore{s.layers, s.logGrants} {
		if parts != nil {
			total += parts.Bytes()
		}
	}
	if s.ingress != nil {
		total += s.ingress.Bytes()
	}
	if s.orders != nil {
		total += s.orders.Bytes()
	}
	if s.peers != nil {
		total += s.peers.Bytes()
	}
	if s.returns != nil {
		total += s.returns.store.Bytes()
	}
	return total
}

// Bytes is the size of the held envelopes.
func (s *Store) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, envelope := range s.envelopes {
		total += len(envelope)
	}
	return total
}

// Bytes is the size of the held parts.
func (s *LayersStore) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, part := range s.parts {
		total += len(part.frame)
	}
	return total
}

// Bytes is the size of the held secret updates.
func (s *SecretUpdateStore) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytes
}

// Bytes is the size of the held orders.
func (s *SnapshotOrderStore) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, lease := range s.leases {
		total += lease.bytes
	}
	return total
}

// Bytes is the size of the held peer records.
func (s *PeerRecordStore) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.size
}
