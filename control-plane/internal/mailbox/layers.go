package mailbox

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/envelopesig"
)

// The image-layers route (ADR-077 Amendment 1, LY2): GET and PUT on
// /envelopes/{lease_id}/image-layers. The frame's rules live in envelopesig; this
// file holds the store and the HTTP rules.
//
//   - PUT: the lease exists and is not terminal (Completed or Expired). Unlike a
//     spec envelope, a layer part is not refused after deploy confirmation: it is
//     kept until the lease ends or its not_after, whichever is first. The PUT
//     header signature names the kind, and the frame's own signature is checked
//     too. Both are the lease consumer's. A stored part is replaced only by a
//     part with a strictly later not_after; any other PUT is 409.
//   - GET: the held part (200), nothing held or an expired one (404), or the
//     lease ended (410, and the part is deleted).
//   - One part per lease; at most maxLeases leases, as for the spec store.

// The layers store has its own bounds (LY6): it does not share the spec store's, whose
// entries leave at confirmation, while a part lasts for the whole lease. Both are options
// of the mailbox (LY6b): these are the defaults.
const (
	// defaultLayersLeases bounds the leases that hold a part. It matches the spec store's
	// default (--max-leases), since a part lasts for the whole lease.
	defaultLayersLeases = 1024
	// defaultLayersPerConsumer bounds the parts one consumer account holds at once.
	defaultLayersPerConsumer = 16
	// maxLayersLifetime is the longest a part may run from now (LY8). It matches the read
	// grant's own maximum, tenantobjects.MaxGrantLifetime (30 days): a part names the grant.
	maxLayersLifetime = 30 * 24 * 3600
)

// MaxLayersPartBytes bounds a layers PUT. The Agent's plaintext part is at most 64 KiB
// (image_layers_part::MAX_LAYERS_PART_BYTES); sealing adds a fixed overhead, so this is
// the plaintext bound plus room for the sealing and the frame header.
const MaxLayersPartBytes = 128 << 10

// LayersPathSuffix is the path suffix that names the layers route under /envelopes/{id}.
const LayersPathSuffix = "/image-layers"

// LogGrantPathSuffix is the path suffix of the log-grant route under /envelopes/{id}: the
// tenant's write grant for the lease's logs (ADR-068 Amendment 2).
const LogGrantPathSuffix = "/log-grant"

// Layers errors, each a named refusal.
var (
	// ErrLayersNotLater reports a replacement whose not_after is not later than the held part's.
	ErrLayersNotLater = errors.New("mailbox: a layer part replaces a held one only with a strictly later not_after (ADR-077 Amendment 1)")
	// ErrLayersExpired reports a part whose not_after has already passed.
	ErrLayersExpired = errors.New("mailbox: the layer part's not_after has already passed")
	// ErrLayersFrame reports a PUT body that is not a well-formed frame.
	ErrLayersFrame = errors.New("mailbox: the layer part is not a well-formed frame")
	// ErrLayersLifetime reports a not_after further off than the read grant's own maximum.
	ErrLayersLifetime = errors.New("mailbox: the layer part's not_after is beyond the read grant's maximum lifetime (30 days)")
	// ErrLayersConsumerLimit reports a consumer already holding its share of parts.
	ErrLayersConsumerLimit = errors.New("mailbox: this consumer already holds its maximum number of layer parts")
	// ErrLayersSignature reports a frame whose signature does not verify against the lease's consumer.
	ErrLayersSignature = errors.New("mailbox: the layer part's signature does not verify against the lease's consumer (ADR-077 Amendment 1)")
)

type heldLayers struct {
	frame    []byte
	notAfter uint64
	consumer [32]byte
	// signer is the key the part was put under (ADR-045 Amendment 12).
	signer [32]byte
}

// LayersStore holds at most one layer part per lease, bounded by maxLeases leases and by
// maxLayersPerConsumer per consumer account.
type LayersStore struct {
	// kind names the content the store holds; its signatures are checked with its domains.
	kind        envelopesig.Kind
	mu          sync.Mutex
	parts       map[uint64]heldLayers
	perOwner    map[[32]byte]int
	maxLeases   int
	maxPerOwner int
}

// NewLayersStore builds a layers store bounded to maxLeases held leases and maxPerOwner
// parts per consumer account.
func NewLayersStore(maxLeases, maxPerOwner int) *LayersStore {
	return NewLayersStoreFor(envelopesig.ImageLayers, maxLeases, maxPerOwner)
}

// NewLayersStoreFor builds a store for one kind of part. Each kind has its own store and
// bounds, so one kind's parts never count against another's.
func NewLayersStoreFor(kind envelopesig.Kind, maxLeases, maxPerOwner int) *LayersStore {
	if maxLeases < 1 {
		maxLeases = 1
	}
	if maxPerOwner < 1 {
		maxPerOwner = 1
	}
	return &LayersStore{
		kind:        kind,
		parts:       map[uint64]heldLayers{},
		perOwner:    map[[32]byte]int{},
		maxLeases:   maxLeases,
		maxPerOwner: maxPerOwner,
	}
}

// Put stores frame for leaseID. A held part is replaced only by a strictly later
// not_after (ErrLayersNotLater); a new lease counts against the store bound (ErrStoreFull)
// and the consumer's share (ErrLayersConsumerLimit).
func (s *LayersStore) Put(leaseID uint64, frame []byte, notAfter uint64, consumer [32]byte) error {
	return s.PutFor(leaseID, frame, notAfter, consumer, [32]byte{})
}

// PutFor is Put for a part signed by signer (ADR-045 Amendment 12). A part held under another key, which the account
// has since replaced, is replaced whatever its not_after, so the replaced key cannot block the new one.
func (s *LayersStore) PutFor(leaseID uint64, frame []byte, notAfter uint64, consumer, signer [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, exists := s.parts[leaseID]; exists {
		if held.signer == signer && notAfter <= held.notAfter {
			return ErrLayersNotLater
		}
	} else {
		if len(s.parts) >= s.maxLeases {
			return ErrStoreFull
		}
		if s.perOwner[consumer] >= s.maxPerOwner {
			return ErrLayersConsumerLimit
		}
		s.perOwner[consumer]++
	}
	stored := make([]byte, len(frame))
	copy(stored, frame)
	s.parts[leaseID] = heldLayers{frame: stored, notAfter: notAfter, consumer: consumer, signer: signer}
	return nil
}

// DeleteIfUnchanged removes the part for leaseID only while its not_after is still
// notAfter (LY7): a renewal stored after the read is not deleted with the old part.
// It reports whether it deleted.
func (s *LayersStore) DeleteIfUnchanged(leaseID, notAfter uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.parts[leaseID]
	if !ok || held.notAfter != notAfter {
		return false
	}
	s.release(leaseID, held)
	return true
}

// release drops a held part and its consumer count. The caller holds the lock.
func (s *LayersStore) release(leaseID uint64, held heldLayers) {
	delete(s.parts, leaseID)
	if s.perOwner[held.consumer] <= 1 {
		delete(s.perOwner, held.consumer)
	} else {
		s.perOwner[held.consumer]--
	}
}

// Get returns a copy of the held frame and its not_after, and whether one is held.
func (s *LayersStore) Get(leaseID uint64) ([]byte, uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.parts[leaseID]
	if !ok {
		return nil, 0, false
	}
	stored := make([]byte, len(held.frame))
	copy(stored, held.frame)
	return stored, held.notAfter, true
}

// Delete removes the held part for leaseID (idempotent).
func (s *LayersStore) Delete(leaseID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.parts[leaseID]; ok {
		s.release(leaseID, held)
	}
}

// LeaseIDs returns every lease with a held part.
func (s *LayersStore) LeaseIDs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.parts))
	for leaseID := range s.parts {
		ids = append(ids, leaseID)
	}
	return ids
}

// Bound returns the held-lease bound of the store.
func (s *LayersStore) Bound() int { return s.maxLeases }

// Len returns how many leases hold a part.
func (s *LayersStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.parts)
}

// layersRoute serves /envelopes/{lease_id}/image-layers.
func (s *Server) layersRoute(w http.ResponseWriter, r *http.Request) {
	s.partRoute(w, r, LayersPathSuffix, s.layers)
}

// logGrantRoute serves the log-grant part of a lease: the same GET and PUT as image layers,
// on its own store and with its own signature domains.
func (s *Server) logGrantRoute(w http.ResponseWriter, r *http.Request) {
	s.partRoute(w, r, LogGrantPathSuffix, s.logGrants)
}

// partRoute is the GET and PUT of one kind of sealed part under /envelopes/{id}{suffix}.
func (s *Server) partRoute(w http.ResponseWriter, r *http.Request, suffix string, store *LayersStore) {
	trimmed := strings.TrimSuffix(r.URL.Path, suffix)
	leaseID, err := leaseIDFromPath(trimmed)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.putLayers(w, r, store, leaseID)
	case http.MethodGet:
		s.getLayers(w, r, store, leaseID)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET and PUT on this part only")
	}
}

// putLayers implements the layers PUT's acceptance rules (see the file's doc).
func (s *Server) putLayers(w http.ResponseWriter, r *http.Request, store *LayersStore, leaseID uint64) {
	signature, err := parseSignatureHeader(r.Header.Get(SignatureHeader))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body, err := readBoundedBody(r, MaxLayersPartBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if len(body) <= envelopesig.LayersFrameHeaderLen {
		writeError(w, http.StatusBadRequest, ErrLayersFrame.Error())
		return
	}
	ctx, proven, ok := s.provePut(w, r, leaseID)
	if !ok {
		return
	}
	facts, exists, signer, err := s.validator.LeaseSigner(ctx, leaseID)
	if err != nil {
		s.log.Warn("PutLayers validation failed (chain unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, ErrUnknownLease.Error())
		return
	}
	over, err := leaseOver(r.Context(), s.validator, facts)
	if err != nil {
		s.log.Warn("PutLayers validation failed (finalized head unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if over {
		writeError(w, http.StatusConflict, ErrLeaseTerminal.Error())
		return
	}
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.log.Warn("PutLayers validation failed (genesis unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !store.kind.VerifyPut(genesis, leaseID, body, signer, signature) {
		s.log.Warn("PutLayers refused: the PUT signature does not verify against the lease's consumer", "lease_id", leaseID)
		writeError(w, http.StatusForbidden, ErrSignatureInvalid.Error())
		return
	}
	proven()
	notAfter, _, ok := store.kind.VerifyFrame(genesis, leaseID, body, signer)
	if !ok {
		writeError(w, http.StatusForbidden, ErrLayersSignature.Error())
		return
	}
	now := uint64(time.Now().Unix())
	if notAfter <= now {
		writeError(w, http.StatusBadRequest, ErrLayersExpired.Error())
		return
	}
	if notAfter > now+maxLayersLifetime {
		writeError(w, http.StatusBadRequest, ErrLayersLifetime.Error())
		return
	}
	if err := s.admit(len(body), func() error { return store.PutFor(leaseID, body, notAfter, facts.Consumer, signer) }); err != nil {
		status := http.StatusConflict
		switch {
		case errors.Is(err, ErrStoreFull), errors.Is(err, ErrByteBudget):
			status = http.StatusServiceUnavailable
		case errors.Is(err, ErrLayersConsumerLimit):
			status = http.StatusTooManyRequests
		}
		writeError(w, status, err.Error())
		return
	}
	if held, bound := store.Len(), store.Bound(); held >= bound*3/4 {
		s.log.Warn("layer parts near their store bound", "held", held, "bound", bound)
	}
	s.log.Info("PutLayers accepted", "lease_id", leaseID, "bytes", len(body), "not_after", notAfter, "held", store.Len())
	w.WriteHeader(http.StatusOK)
}

// getLayers serves the held part, or refuses it when it has expired or the lease has ended.
func (s *Server) getLayers(w http.ResponseWriter, r *http.Request, store *LayersStore, leaseID uint64) {
	frame, notAfter, held := store.Get(leaseID)
	if !held {
		writeError(w, http.StatusNotFound, "mailbox holds no layer part for this lease")
		return
	}
	if notAfter <= uint64(time.Now().Unix()) {
		store.DeleteIfUnchanged(leaseID, notAfter)
		writeError(w, http.StatusNotFound, "the layer part has expired")
		return
	}
	deleted, err := s.deleteLayersIfDone(r.Context(), s.validator, store, leaseID)
	if err != nil {
		s.log.Warn("GetLayers deletion check failed (chain unavailable); serving the part anyway", "lease_id", leaseID, "err", err)
	} else if deleted {
		writeError(w, http.StatusGone, "the lease has ended; the layer part was deleted (ADR-077 Amendment 1)")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(frame)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame)
}

// deleteLayersIfDone deletes the held part when the lease has ended (Completed, Expired, or gone)
// or its not_after has passed. Confirmation does not end it: the part lives until the lease ends.
func (s *Server) deleteLayersIfDone(ctx context.Context, chain ChainValidator, store *LayersStore, leaseID uint64) (bool, error) {
	_, notAfter, held := store.Get(leaseID)
	if !held {
		return false, nil
	}
	if notAfter <= uint64(time.Now().Unix()) {
		return store.DeleteIfUnchanged(leaseID, notAfter), nil
	}
	facts, exists, err := chain.Lease(ctx, leaseID)
	if err != nil {
		return false, err
	}
	over := !exists
	if exists {
		if over, err = leaseOver(ctx, chain, facts); err != nil {
			return false, err
		}
	}
	if over {
		return store.DeleteIfUnchanged(leaseID, notAfter), nil
	}
	return false, nil
}

// sweepLayers is the layers half of SweepOnce: it drops expired parts and parts of ended leases.
func (s *Server) sweepLayers(ctx context.Context, chain ChainValidator) int {
	deleted := 0
	for _, store := range []*LayersStore{s.layers, s.logGrants} {
		if store == nil {
			continue
		}
		for _, leaseID := range store.LeaseIDs() {
			didDelete, err := s.deleteLayersIfDone(ctx, chain, store, leaseID)
			if err != nil {
				s.log.Warn("sweep: layer part check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
				continue
			}
			if didDelete {
				deleted++
			}
		}
	}
	return deleted
}

// ConfigureLayers serves the image-layers route with these bounds (LY6b): the held-lease
// bound and the parts per consumer. Off until called: the route answers 404. It replaces
// the store, so it is called before the server serves.
func (s *Server) ConfigureLayers(maxLeases, maxPerOwner int) error {
	if maxLeases < 1 || maxPerOwner < 1 {
		return errors.New("mailbox: the layer part bounds must be at least 1")
	}
	s.layers = NewLayersStore(maxLeases, maxPerOwner)
	return nil
}

// ConfigureLogGrants serves the log-grant route with these bounds; off until called. Its
// own store, so a log grant never counts against the image layers' bounds, and the reverse.
func (s *Server) ConfigureLogGrants(maxLeases, maxPerOwner int) error {
	if maxLeases < 1 || maxPerOwner < 1 {
		return errors.New("mailbox: the log grant part bounds must be at least 1")
	}
	s.logGrants = NewLayersStoreFor(envelopesig.LogGrant, maxLeases, maxPerOwner)
	return nil
}
