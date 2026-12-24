package mailbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// Snapshot order mailbox (ADR-057 Amendment 4). The tenant's client PUTs one
// sealed order per (lease, sequence); the provider Agent GETs them and opens
// them with its own key. The mailbox serves bytes only: it never opens an
// order and never sees the DEK. Its own checks are the write rules below.

const (
	snapshotOrdersPathBase = "/snapshot-orders/"

	// SnapshotOrderSignatureHdr carries the consumer's Ed25519 signature
	// (hex, 64 bytes) over SnapshotOrderPutDigest.
	SnapshotOrderSignatureHdr = "X-OpenInfra-Consumer-Signature"

	// MaxSnapshotOrderBytes bounds one sealed order (a typical one is a few KiB:
	// the tenant's composite key and signature dominate).
	MaxSnapshotOrderBytes = 64 * 1024
	// MaxSnapshotOrdersPerLease bounds the orders a lease may hold at once.
	// Held orders are dropped once they can no longer be live (see Put), so
	// this bounds what is stored at once; the sequence keeps growing.
	MaxSnapshotOrdersPerLease = 64
	// MaxSnapshotOrderBytesPerLease bounds the bytes one lease may hold at once.
	MaxSnapshotOrderBytesPerLease = 1024 * 1024
	// MaxSnapshotOrderSequenceGap refuses a sequence more than this far above
	// the highest one the lease has seen, so a writer cannot skip ahead to park
	// entries far away.
	MaxSnapshotOrderSequenceGap = 16
	// DefaultMaxSnapshotLeases bounds how many leases hold orders at once.
	DefaultMaxSnapshotLeases = 256

	// snapshotOrderLifetimeBlocks is the longest an order can stay live after
	// the head it was sealed at: 12 hours at 3 s blocks (ADR-057, the client's cap).
	snapshotOrderLifetimeBlocks uint64 = 12 * 3600 / 3

	snapshotOrderPutPrefix = "openinfra-snapshot-order-put-v1\x00"
)

var (
	// ErrOrderConflict: an entry already exists at this sequence with other bytes.
	ErrOrderConflict = errors.New("mailbox: an order with other bytes is already held at this sequence")
	// ErrOrderSequenceTooFar: the sequence is more than the allowed gap above the highest seen.
	ErrOrderSequenceTooFar = errors.New("mailbox: the sequence is too far above the highest seen for this lease")
	// ErrOrderLeaseFull: the lease already holds its maximum number of orders.
	ErrOrderLeaseFull = errors.New("mailbox: the lease already holds its maximum number of orders")
	// ErrOrderLeaseBytes: the order would exceed the lease's byte budget.
	ErrOrderLeaseBytes = errors.New("mailbox: the order would exceed the lease's byte budget")
	// ErrOrderStoreFull: too many leases hold orders.
	ErrOrderStoreFull = errors.New("mailbox: the order store is full")
	// ErrOrderSequenceReused: the sequence is at or below the highest this lease has
	// ever accepted and no entry is held there. A sequence carries one order forever:
	// once its entry is dropped it is not reused.
	ErrOrderSequenceReused = errors.New("mailbox: the sequence is at or below one this lease has already used")
	// ErrOrderSequenceZero: sequence 0 is never an order (the Agent's first is 1).
	ErrOrderSequenceZero = errors.New("mailbox: sequence 0 is not an order")
)

// snapshotOrderEntry is one held order and the finalized block it arrived at.
type snapshotOrderEntry struct {
	envelope []byte
	received uint64
}

type snapshotOrderLease struct {
	entries map[uint64]snapshotOrderEntry
	highest uint64
	bytes   int
}

// SnapshotOrderStore holds sealed orders in memory, bounded per lease and in
// total. Nothing is persisted: a restart loses the orders, and the tenant
// re-sends them (an order the Agent already ran is refused by its ledger).
type SnapshotOrderStore struct {
	mu        sync.Mutex
	leases    map[uint64]*snapshotOrderLease
	maxLeases int
}

// NewSnapshotOrderStore builds an empty store holding orders for at most maxLeases leases.
func NewSnapshotOrderStore(maxLeases int) *SnapshotOrderStore {
	return &SnapshotOrderStore{leases: make(map[uint64]*snapshotOrderLease), maxLeases: maxLeases}
}

// Put stores envelope at (lease, sequence), received at the finalized head.
// Entries that can no longer be live are dropped first: an order expires at
// most snapshotOrderLifetimeBlocks after the head it was sealed at, and that
// head is no later than the receipt, so an entry received at R is dead from
// R+snapshotOrderLifetimeBlocks on.
//
// A sequence carries one order forever. A byte-identical resend at a held
// sequence succeeds without change (a client whose answer was lost must not be
// forced to sign a second order); different bytes at a held sequence are a
// conflict; a sequence at or below the highest ever accepted, with no entry
// held, is refused even though its entry is gone. Returns created=false for
// the identical resend.
func (s *SnapshotOrderStore) Put(leaseID, sequence uint64, envelope []byte, head uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sequence == 0 {
		return false, ErrOrderSequenceZero
	}
	lease, ok := s.leases[leaseID]
	if ok {
		pruneLocked(lease, head)
		if held, taken := lease.entries[sequence]; taken {
			if bytes.Equal(held.envelope, envelope) {
				return false, nil
			}
			return false, ErrOrderConflict
		}
		if sequence <= lease.highest {
			return false, ErrOrderSequenceReused
		}
		if sequence-lease.highest > MaxSnapshotOrderSequenceGap {
			return false, ErrOrderSequenceTooFar
		}
		if len(lease.entries) >= MaxSnapshotOrdersPerLease {
			return false, ErrOrderLeaseFull
		}
		if lease.bytes+len(envelope) > MaxSnapshotOrderBytesPerLease {
			return false, ErrOrderLeaseBytes
		}
	} else {
		if len(s.leases) >= s.maxLeases {
			return false, ErrOrderStoreFull
		}
		// A new lease starts with a highest of 0, so only sequences up to the gap are accepted.
		if sequence > MaxSnapshotOrderSequenceGap {
			return false, ErrOrderSequenceTooFar
		}
		lease = &snapshotOrderLease{entries: make(map[uint64]snapshotOrderEntry)}
		s.leases[leaseID] = lease
	}
	lease.entries[sequence] = snapshotOrderEntry{envelope: append([]byte(nil), envelope...), received: head}
	lease.bytes += len(envelope)
	if sequence > lease.highest {
		lease.highest = sequence
	}
	return true, nil
}

// pruneLocked drops the lease's entries that can no longer be live at head.
// The highest sequence is kept on the lease record, so it never moves back.
func pruneLocked(lease *snapshotOrderLease, head uint64) {
	for sequence, entry := range lease.entries {
		if head >= entry.received && head-entry.received >= snapshotOrderLifetimeBlocks {
			lease.bytes -= len(entry.envelope)
			delete(lease.entries, sequence)
		}
	}
}

// PruneAll drops expired entries of every lease at head. A lease record stays
// (with its highest sequence) until DeleteLease: the highest must outlive the
// entries, so a dropped sequence is never accepted again.
func (s *SnapshotOrderStore) PruneAll(head uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, lease := range s.leases {
		pruneLocked(lease, head)
	}
}

// Get returns the order held at (lease, sequence).
func (s *SnapshotOrderStore) Get(leaseID, sequence uint64) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, ok := s.leases[leaseID]
	if !ok {
		return nil, false
	}
	entry, ok := lease.entries[sequence]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), entry.envelope...), true
}

// Lowest returns the lowest sequence the lease still holds. The reader uses it
// only as a place to start its scan after a long outage; it never moves the
// Agent's replay ledger.
func (s *SnapshotOrderStore) Lowest(leaseID uint64) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, ok := s.leases[leaseID]
	if !ok || len(lease.entries) == 0 {
		return 0, false
	}
	var low uint64
	first := true
	for sequence := range lease.entries {
		if first || sequence < low {
			low, first = sequence, false
		}
	}
	return low, true
}

// DeleteLease drops every order held for a lease.
func (s *SnapshotOrderStore) DeleteLease(leaseID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.leases, leaseID)
}

// LeaseIDs lists the leases that hold orders.
func (s *SnapshotOrderStore) LeaseIDs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.leases))
	for id := range s.leases {
		ids = append(ids, id)
	}
	return ids
}

// SnapshotOrderPutDigest is the digest the consumer signs for one PUT: the
// prefix, the chain genesis, the lease, the sequence and the SHA-256 of the
// sealed bytes. Everything is fixed-width or hashed, so no field can shift.
func SnapshotOrderPutDigest(genesis [32]byte, leaseID, sequence uint64, envelope []byte) [32]byte {
	body := sha256.Sum256(envelope)
	h := sha256.New()
	h.Write([]byte(snapshotOrderPutPrefix))
	h.Write(genesis[:])
	var word [8]byte
	binary.LittleEndian.PutUint64(word[:], leaseID)
	h.Write(word[:])
	binary.LittleEndian.PutUint64(word[:], sequence)
	h.Write(word[:])
	h.Write(body[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerifySnapshotOrderPut reports whether sig is the consumer's signature over the PUT digest.
func VerifySnapshotOrderPut(genesis [32]byte, leaseID, sequence uint64, envelope []byte, consumer [32]byte, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	digest := SnapshotOrderPutDigest(genesis, leaseID, sequence, envelope)
	return ed25519.Verify(consumer[:], digest[:], sig)
}

// parseSnapshotOrderPath reads /snapshot-orders/{lease}/{sequence}.
func parseSnapshotOrderPath(path string) (uint64, uint64, error) {
	rest := strings.TrimPrefix(path, snapshotOrdersPathBase)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return 0, 0, errors.New("mailbox: path must be /snapshot-orders/{lease_id}/{sequence}")
	}
	lease, err := parseDecimal(parts[0])
	if err != nil {
		return 0, 0, errors.New("mailbox: lease_id must be a decimal number")
	}
	seq, err := parseDecimal(parts[1])
	if err != nil {
		return 0, 0, errors.New("mailbox: sequence must be a decimal number")
	}
	return lease, seq, nil
}

func parseDecimal(s string) (uint64, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, errors.New("not canonical decimal")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("not decimal")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func (s *Server) snapshotOrdersHandler(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, snapshotOrdersPathBase)
	if r.Method == http.MethodGet && !strings.Contains(rest, "/") {
		leaseID, err := parseDecimal(rest)
		if err != nil {
			writeError(w, http.StatusBadRequest, "mailbox: lease_id must be a decimal number")
			return
		}
		s.getSnapshotOrderLowest(w, leaseID)
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.putSnapshotOrder(w, r)
	case http.MethodGet:
		s.getSnapshotOrder(w, r)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET and PUT on snapshot orders only")
	}
}

// putSnapshotOrder: the cheap shape checks first, then the chain (lease Active,
// genesis, head), then the consumer signature. A chain outage refuses the write.
func (s *Server) putSnapshotOrder(w http.ResponseWriter, r *http.Request) {
	leaseID, sequence, err := parseSnapshotOrderPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sig, err := hex.DecodeString(r.Header.Get(SnapshotOrderSignatureHdr))
	if err != nil || len(sig) != ed25519.SignatureSize {
		writeError(w, http.StatusBadRequest, "mailbox: "+SnapshotOrderSignatureHdr+" must be a hex Ed25519 signature")
		return
	}
	body, err := readBoundedBody(r, MaxSnapshotOrderBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	facts, exists, err := s.validator.Lease(r.Context(), leaseID)
	if err != nil {
		s.log.Warn("snapshot order PUT validation failed (chain unavailable); refusing", "lease_id", leaseID)
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, "mailbox: no finalized lease with this id")
		return
	}
	if facts.State != LeaseStateActive {
		writeError(w, http.StatusConflict, "mailbox: lease is not Active; snapshot orders are refused")
		return
	}
	if over, err := leaseOver(r.Context(), s.validator, facts); err != nil {
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	} else if over {
		writeError(w, http.StatusConflict, "mailbox: lease has ended; snapshot orders are refused")
		return
	}
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.log.Warn("snapshot order PUT validation failed (genesis unavailable); refusing", "lease_id", leaseID)
		writeError(w, http.StatusServiceUnavailable, "mailbox: the chain genesis is unavailable; refusing")
		return
	}
	if !VerifySnapshotOrderPut(genesis, leaseID, sequence, body, facts.Consumer, sig) {
		s.log.Warn("snapshot order PUT refused: the signature does not verify against the lease's consumer", "lease_id", leaseID)
		writeError(w, http.StatusForbidden, "mailbox: the signature does not verify against the lease's consumer")
		return
	}
	head, err := s.validator.FinalizedBlock(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized head is unavailable; refusing")
		return
	}
	err = s.admit(len(body), func() error {
		_, err := s.orders.Put(leaseID, sequence, body, head)
		return err
	})
	if err != nil {
		switch err {
		case ErrByteBudget:
			writeError(w, http.StatusServiceUnavailable, err.Error())
		case ErrOrderConflict:
			writeError(w, http.StatusConflict, err.Error())
		case ErrOrderSequenceTooFar, ErrOrderSequenceZero:
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		case ErrOrderSequenceReused:
			writeError(w, http.StatusConflict, err.Error())
		case ErrOrderLeaseFull, ErrOrderLeaseBytes:
			writeError(w, http.StatusTooManyRequests, err.Error())
		default:
			writeError(w, http.StatusInsufficientStorage, err.Error())
		}
		return
	}
	// 200 for both a new entry and a byte-identical resend.
	w.WriteHeader(http.StatusOK)
}

// getSnapshotOrderLowest serves GET /snapshot-orders/{lease}: the lowest
// sequence the lease still holds, as decimal text, or 404 when it holds none.
func (s *Server) getSnapshotOrderLowest(w http.ResponseWriter, leaseID uint64) {
	low, ok := s.orders.Lowest(leaseID)
	if !ok {
		writeError(w, http.StatusNotFound, "mailbox holds no snapshot order for this lease")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(strconv.FormatUint(low, 10)))
}

func (s *Server) getSnapshotOrder(w http.ResponseWriter, r *http.Request) {
	leaseID, sequence, err := parseSnapshotOrderPath(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	envelope, ok := s.orders.Get(leaseID, sequence)
	if !ok {
		writeError(w, http.StatusNotFound, "mailbox holds no snapshot order at this lease and sequence")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(envelope)
}

// EnableSnapshotOrders turns the snapshot order route on, with a store that
// holds orders for at most maxLeases leases. Off by default: until it is
// enabled the path answers 404 and nothing is stored.
func (s *Server) EnableSnapshotOrders(maxLeases int) {
	s.orders = NewSnapshotOrderStore(maxLeases)
}

// sweepSnapshotOrders drops expired entries at the finalized head, and the
// orders of every lease that is no longer Active (ended, or gone). A chain
// read failure keeps them until the next sweep. Does nothing while the route is off.
func (s *Server) sweepSnapshotOrders(ctx context.Context, chain ChainValidator) int {
	if s.orders == nil {
		return 0
	}
	before := len(s.orders.LeaseIDs())
	if head, err := chain.FinalizedBlock(ctx); err == nil {
		s.orders.PruneAll(head)
	} else {
		s.log.Warn("sweep: finalized head unavailable; expired orders kept until the next sweep", "err", err)
	}
	dropped := 0
	for _, leaseID := range s.orders.LeaseIDs() {
		facts, exists, err := chain.Lease(ctx, leaseID)
		if err != nil {
			s.log.Warn("sweep: snapshot order check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		if !exists || facts.State != LeaseStateActive {
			s.orders.DeleteLease(leaseID)
			continue
		}
		over, err := leaseOver(ctx, chain, facts)
		if err != nil {
			s.log.Warn("sweep: snapshot order end check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		if over {
			s.orders.DeleteLease(leaseID)
		}
	}
	dropped += before - len(s.orders.LeaseIDs())
	return dropped
}

// highestFor reports the highest sequence the lease has seen (test helper).
func (s *SnapshotOrderStore) highestFor(leaseID uint64) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lease, ok := s.leases[leaseID]; ok {
		return lease.highest
	}
	return 0
}
