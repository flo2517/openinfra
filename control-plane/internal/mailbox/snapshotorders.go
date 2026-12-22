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
	// MaxSnapshotOrdersPerLease bounds the orders one lease may hold. Entries
	// are not removed when the Agent reads them, so this also bounds the
	// number of snapshot passes a lease can request before it ends.
	MaxSnapshotOrdersPerLease = 64
	// MaxSnapshotOrderBytesPerLease bounds the bytes one lease may hold.
	MaxSnapshotOrderBytesPerLease = 1024 * 1024
	// MaxSnapshotOrderSequenceGap refuses a sequence more than this far above
	// the highest one the lease holds, so a writer cannot skip ahead to park
	// entries far away.
	MaxSnapshotOrderSequenceGap = 16
	// DefaultMaxSnapshotLeases bounds how many leases hold orders at once.
	DefaultMaxSnapshotLeases = 256

	snapshotOrderPutPrefix = "openinfra-snapshot-order-put-v1\x00"
)

var (
	// ErrOrderConflict: an entry already exists at this sequence with other bytes.
	ErrOrderConflict = errors.New("mailbox: an order with other bytes is already held at this sequence")
	// ErrOrderSequenceTooFar: the sequence is more than the allowed gap above the highest held.
	ErrOrderSequenceTooFar = errors.New("mailbox: the sequence is too far above the highest held for this lease")
	// ErrOrderLeaseFull: the lease already holds its maximum number of orders.
	ErrOrderLeaseFull = errors.New("mailbox: the lease already holds its maximum number of orders")
	// ErrOrderLeaseBytes: the order would exceed the lease's byte budget.
	ErrOrderLeaseBytes = errors.New("mailbox: the order would exceed the lease's byte budget")
	// ErrOrderStoreFull: too many leases hold orders.
	ErrOrderStoreFull = errors.New("mailbox: the order store is full")
)

type snapshotOrderLease struct {
	entries map[uint64][]byte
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

// Put stores envelope at (lease, sequence). A byte-identical resend at a
// held sequence succeeds without change (a client whose answer was lost must
// not be forced to sign a second order); different bytes at a held sequence
// are a conflict. Returns created=false for the identical resend.
func (s *SnapshotOrderStore) Put(leaseID, sequence uint64, envelope []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, ok := s.leases[leaseID]
	if ok {
		if held, taken := lease.entries[sequence]; taken {
			if bytes.Equal(held, envelope) {
				return false, nil
			}
			return false, ErrOrderConflict
		}
		if sequence > lease.highest && sequence-lease.highest > MaxSnapshotOrderSequenceGap {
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
		lease = &snapshotOrderLease{entries: make(map[uint64][]byte)}
		s.leases[leaseID] = lease
	}
	lease.entries[sequence] = append([]byte(nil), envelope...)
	lease.bytes += len(envelope)
	if sequence > lease.highest {
		lease.highest = sequence
	}
	return true, nil
}

// Get returns the order held at (lease, sequence).
func (s *SnapshotOrderStore) Get(leaseID, sequence uint64) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, ok := s.leases[leaseID]
	if !ok {
		return nil, false
	}
	envelope, ok := lease.entries[sequence]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), envelope...), true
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
// genesis), then the consumer signature. A chain outage refuses the write.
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
	if _, err := s.orders.Put(leaseID, sequence, body); err != nil {
		switch err {
		case ErrOrderConflict:
			writeError(w, http.StatusConflict, err.Error())
		case ErrOrderSequenceTooFar:
			writeError(w, http.StatusUnprocessableEntity, err.Error())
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

// sweepSnapshotOrders drops the orders of every lease that is no longer
// Active on the finalized chain (ended, or gone). A chain read failure keeps
// them until the next sweep.
func (s *Server) sweepSnapshotOrders(ctx context.Context) int {
	dropped := 0
	for _, leaseID := range s.orders.LeaseIDs() {
		facts, exists, err := s.validator.Lease(ctx, leaseID)
		if err != nil {
			s.log.Warn("sweep: snapshot order check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		if !exists || facts.State != LeaseStateActive {
			s.orders.DeleteLease(leaseID)
			dropped++
		}
	}
	return dropped
}
