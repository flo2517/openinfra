package mailbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// ADR-069 Amendment 3: the signed lease endpoint record, stored by mailboxes.
//
//	PUT /lease-endpoint-records/{lease_id}   body: the wire record (gateway.VerifyLeaseRecord's form)
//
// A record is accepted only when it verifies under the provider's present key
// read from the chain (Keys.CurrentKey), and the lease is Active and before its
// end at the finalized head. One record per lease. The highest signed_at is kept
// per key; a different present key replaces the held record (the old key's
// record is dropped and the store starts again). Records are dropped when their
// lease ends, swept on each PUT against the finalized head. Limits: per provider
// and in total.
//
// This slice is the write side only. The signed GET to registered gateways
// (Amendment 3 "Who may read a record") is a later slice and is not served here.
//
// Off by default: the route exists only after EnableLeaseEndpointRecords.
//
// Refusals: 400 bad lease id, 403 not verified or lease not live, 404 unknown
// lease, 409 stale, 410 lease terminal, 413 over the bound, 503 chain unreadable,
// 507 the store is full (per provider or in total).

const (
	leaseEndpointRecordsPathBase = "/lease-endpoint-records/"
	// maxLeaseEndpointRecordBytes bounds the body: the wire form is at most
	// gateway's leaseRecordWireMaxSize bytes, well under this.
	maxLeaseEndpointRecordBytes = 512
	// DefaultMaxLeasesPerProvider and DefaultMaxLeaseRecords bound the store.
	DefaultMaxLeasesPerProvider = 64
	DefaultMaxLeaseRecords      = 4096
)

var (
	ErrLeaseRecordStale       = errors.New("mailbox: the lease record is not newer than the one held")
	ErrLeaseRecordStoreFull   = errors.New("mailbox: the lease record store is full")
	ErrLeaseRecordNotLive     = errors.New("mailbox: the lease is not Active before its end")
	ErrLeaseRecordNotVerified = errors.New("mailbox: the lease record does not verify under the provider's present key")
)

// heldLeaseRecord is the newest accepted record of one lease.
type heldLeaseRecord struct {
	provider [32]byte
	key      [32]byte
	signedAt uint64
	end      uint32
	wire     []byte
}

// LeaseEndpointStore keeps the newest accepted record per lease.
type LeaseEndpointStore struct {
	mu             sync.Mutex
	genesis        [32]byte
	clock          func() time.Time
	records        map[uint64]heldLeaseRecord
	perProvider    map[[32]byte]int
	maxPerProvider int
	maxRecords     int
	// reads is the signed read's state (budgets, mailbox identifier, GT1).
	reads leaseReadState
}

// NewLeaseEndpointStore returns an empty store for one chain.
func NewLeaseEndpointStore(genesis [32]byte, maxPerProvider, maxRecords int) *LeaseEndpointStore {
	return &LeaseEndpointStore{
		genesis:        genesis,
		clock:          time.Now,
		records:        map[uint64]heldLeaseRecord{},
		perProvider:    map[[32]byte]int{},
		maxPerProvider: maxPerProvider,
		maxRecords:     maxRecords,
		reads: leaseReadState{
			puts:       newSourceLimiter(maxLeasePutsPerSourcePerMinute),
			gets:       newSourceLimiter(maxLeaseGetsPerSourcePerMinute),
			accounts:   newSourceLimiter(maxLeaseGetsPerSourcePerMinute),
			badSigs:    &badSignatures{},
			requireTLS: true, // GT1: a signed read is https unless the dev switch says otherwise
		},
	}
}

// put stores a verified record for lease. It returns nil when the record is
// stored or is the identical record already held.
func (s *LeaseEndpointStore) put(lease uint64, rec gateway.LeaseRecord, wire []byte, key [32]byte, end uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, exists := s.records[lease]
	switch {
	case exists && held.key == key:
		if rec.SignedAt < held.signedAt {
			return ErrLeaseRecordStale
		}
		if rec.SignedAt == held.signedAt {
			if bytes.Equal(held.wire, wire) {
				return nil
			}
			return ErrLeaseRecordStale
		}
	case exists:
		// The provider's present key changed: the old key's record is dropped.
		s.perProvider[held.provider]--
		delete(s.records, lease)
	}
	if !exists || held.key != key {
		if s.perProvider[rec.Provider] >= s.maxPerProvider || len(s.records) >= s.maxRecords {
			return ErrLeaseRecordStoreFull
		}
		s.perProvider[rec.Provider]++
	}
	s.records[lease] = heldLeaseRecord{
		provider: rec.Provider,
		key:      key,
		signedAt: rec.SignedAt,
		end:      end,
		wire:     append([]byte(nil), wire...),
	}
	return nil
}

// get returns the held wire record of lease.
func (s *LeaseEndpointStore) get(lease uint64) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.records[lease]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), held.wire...), true
}

// sweep drops every record whose lease has ended at the finalized block.
func (s *LeaseEndpointStore) sweep(finalized uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	dropped := 0
	for lease, held := range s.records {
		if finalized >= uint64(held.end) {
			s.perProvider[held.provider]--
			delete(s.records, lease)
			dropped++
		}
	}
	return dropped
}

// Len reports how many leases hold a record.
func (s *LeaseEndpointStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

// EnableLeaseEndpointRecords turns the lease endpoint record route on, reading
// the chain through mesh. Off by default: call it before Handler.
func (s *Server) EnableLeaseEndpointRecords(mesh MeshValidator, genesis [32]byte, maxPerProvider, maxRecords int) *LeaseEndpointStore {
	s.leaseRecords = NewLeaseEndpointStore(genesis, maxPerProvider, maxRecords)
	s.leaseMesh = mesh
	return s.leaseRecords
}

func (s *Server) leaseEndpointRecordsHandler(w http.ResponseWriter, r *http.Request) {
	leaseID, err := strconv.ParseUint(strings.TrimPrefix(r.URL.Path, leaseEndpointRecordsPathBase), 10, 64)
	if err != nil || strings.Contains(r.URL.Path[len(leaseEndpointRecordsPathBase):], "/") {
		writeError(w, http.StatusBadRequest, "the path is /lease-endpoint-records/{lease_id}")
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.putLeaseEndpointRecord(w, r, leaseID)
	case http.MethodGet:
		s.getLeaseEndpointRecord(w, r, leaseID)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "this route takes GET (signed, registered gateways) and PUT")
	}
}

func (s *Server) putLeaseEndpointRecord(w http.ResponseWriter, r *http.Request, leaseID uint64) {
	if !s.leaseRecords.reads.puts.allow(sourceOf(r), s.leaseRecords.clock()) {
		writeError(w, http.StatusTooManyRequests, "too many record PUTs from this source")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLeaseEndpointRecordBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "the lease record is larger than the bound")
		return
	}
	if s.leaseRecords.reads.badSigs.over(r) {
		writeError(w, http.StatusTooManyRequests, "too many refused signatures from this source")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	head, err := s.leaseMesh.AtHead(ctx)
	if err != nil {
		s.log.Warn("lease endpoint record refused (chain unavailable)", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	finalized := head.FinalizedBlock()
	s.leaseRecords.sweep(finalized)
	facts, exists, err := head.Lease(ctx, leaseID)
	switch {
	case err != nil:
		s.log.Warn("lease endpoint record refused (chain unavailable)", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	case !exists:
		writeError(w, http.StatusNotFound, ErrUnknownLease.Error())
		return
	case facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired:
		writeError(w, http.StatusGone, ErrLeaseTerminal.Error())
		return
	case facts.State != LeaseStateActive || finalized >= uint64(facts.End):
		writeError(w, http.StatusForbidden, ErrLeaseRecordNotLive.Error())
		return
	}
	presentKey, err := head.PresentKey(ctx, facts.Provider)
	if err != nil {
		s.log.Warn("lease endpoint record refused (chain unavailable)", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	rec, err := gateway.VerifyLeaseRecord(body, s.leaseRecords.genesis, facts.Provider, leaseID, ed25519.PublicKey(presentKey[:]), s.leaseRecords.clock())
	if err != nil || rec.LeaseID != leaseID {
		s.leaseRecords.reads.badSigs.add(r)
		writeError(w, http.StatusForbidden, ErrLeaseRecordNotVerified.Error())
		return
	}
	switch err := s.leaseRecords.put(leaseID, rec, body, presentKey, facts.End); {
	case err == nil:
		s.log.Info("lease endpoint record stored", "lease_id", leaseID, "signed_at", rec.SignedAt)
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrLeaseRecordStale):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrLeaseRecordStoreFull):
		writeError(w, http.StatusInsufficientStorage, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}
