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

// MaxLayersPartBytes bounds a layers PUT. The Agent's plaintext part is at most 64 KiB
// (image_layers_part::MAX_LAYERS_PART_BYTES); sealing adds a fixed overhead, so this is
// the plaintext bound plus room for the sealing and the frame header.
const MaxLayersPartBytes = 128 << 10

// LayersPathSuffix is the path suffix that names the layers route under /envelopes/{id}.
const LayersPathSuffix = "/image-layers"

// Layers errors, each a named refusal.
var (
	// ErrLayersNotLater reports a replacement whose not_after is not later than the held part's.
	ErrLayersNotLater = errors.New("mailbox: a layer part replaces a held one only with a strictly later not_after (ADR-077 Amendment 1)")
	// ErrLayersExpired reports a part whose not_after has already passed.
	ErrLayersExpired = errors.New("mailbox: the layer part's not_after has already passed")
	// ErrLayersFrame reports a PUT body that is not a well-formed frame.
	ErrLayersFrame = errors.New("mailbox: the layer part is not a well-formed frame")
	// ErrLayersSignature reports a frame whose signature does not verify against the lease's consumer.
	ErrLayersSignature = errors.New("mailbox: the layer part's signature does not verify against the lease's consumer (ADR-077 Amendment 1)")
)

type heldLayers struct {
	frame    []byte
	notAfter uint64
}

// LayersStore holds at most one layer part per lease, bounded by maxLeases leases.
type LayersStore struct {
	mu        sync.Mutex
	parts     map[uint64]heldLayers
	maxLeases int
}

// NewLayersStore builds a layers store bounded to maxLeases held leases.
func NewLayersStore(maxLeases int) *LayersStore {
	if maxLeases < 1 {
		maxLeases = 1
	}
	return &LayersStore{parts: map[uint64]heldLayers{}, maxLeases: maxLeases}
}

// Put stores frame for leaseID. A held part is replaced only by a strictly later
// not_after (ErrLayersNotLater); a new lease counts against the bound (ErrStoreFull).
func (s *LayersStore) Put(leaseID uint64, frame []byte, notAfter uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, exists := s.parts[leaseID]; exists {
		if notAfter <= held.notAfter {
			return ErrLayersNotLater
		}
	} else if len(s.parts) >= s.maxLeases {
		return ErrStoreFull
	}
	stored := make([]byte, len(frame))
	copy(stored, frame)
	s.parts[leaseID] = heldLayers{frame: stored, notAfter: notAfter}
	return nil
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
	delete(s.parts, leaseID)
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

// Len returns how many leases hold a part.
func (s *LayersStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.parts)
}

// layersRoute serves /envelopes/{lease_id}/image-layers.
func (s *Server) layersRoute(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimSuffix(r.URL.Path, LayersPathSuffix)
	leaseID, err := leaseIDFromPath(trimmed)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.putLayers(w, r, leaseID)
	case http.MethodGet:
		s.getLayers(w, r, leaseID)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET and PUT on image layers only")
	}
}

// putLayers implements the layers PUT's acceptance rules (see the file's doc).
func (s *Server) putLayers(w http.ResponseWriter, r *http.Request, leaseID uint64) {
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
	facts, exists, err := s.validator.Lease(r.Context(), leaseID)
	if err != nil {
		s.log.Warn("PutLayers validation failed (chain unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, ErrUnknownLease.Error())
		return
	}
	if facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired {
		writeError(w, http.StatusConflict, ErrLeaseTerminal.Error())
		return
	}
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.log.Warn("PutLayers validation failed (genesis unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !envelopesig.VerifyLayersPut(genesis, leaseID, body, facts.Consumer, signature) {
		s.log.Warn("PutLayers refused: the PUT signature does not verify against the lease's consumer", "lease_id", leaseID)
		writeError(w, http.StatusForbidden, ErrSignatureInvalid.Error())
		return
	}
	notAfter, _, ok := envelopesig.VerifyLayersFrame(genesis, leaseID, body, facts.Consumer)
	if !ok {
		writeError(w, http.StatusForbidden, ErrLayersSignature.Error())
		return
	}
	if notAfter <= uint64(time.Now().Unix()) {
		writeError(w, http.StatusBadRequest, ErrLayersExpired.Error())
		return
	}
	if err := s.layers.Put(leaseID, body, notAfter); err != nil {
		status := http.StatusConflict
		if errors.Is(err, ErrStoreFull) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	s.log.Info("PutLayers accepted", "lease_id", leaseID, "bytes", len(body), "not_after", notAfter, "held", s.layers.Len())
	w.WriteHeader(http.StatusOK)
}

// getLayers serves the held part, or refuses it when it has expired or the lease has ended.
func (s *Server) getLayers(w http.ResponseWriter, r *http.Request, leaseID uint64) {
	frame, notAfter, held := s.layers.Get(leaseID)
	if !held {
		writeError(w, http.StatusNotFound, "mailbox holds no layer part for this lease")
		return
	}
	if notAfter <= uint64(time.Now().Unix()) {
		s.layers.Delete(leaseID)
		writeError(w, http.StatusNotFound, "the layer part has expired")
		return
	}
	deleted, err := s.deleteLayersIfDone(r.Context(), leaseID)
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
func (s *Server) deleteLayersIfDone(ctx context.Context, leaseID uint64) (bool, error) {
	if _, notAfter, held := s.layers.Get(leaseID); held && notAfter <= uint64(time.Now().Unix()) {
		s.layers.Delete(leaseID)
		return true, nil
	}
	facts, exists, err := s.validator.Lease(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if !exists || facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired {
		s.layers.Delete(leaseID)
		return true, nil
	}
	return false, nil
}

// sweepLayers is the layers half of SweepOnce: it drops expired parts and parts of ended leases.
func (s *Server) sweepLayers(ctx context.Context) int {
	deleted := 0
	for _, leaseID := range s.layers.LeaseIDs() {
		didDelete, err := s.deleteLayersIfDone(ctx, leaseID)
		if err != nil {
			s.log.Warn("sweep: layer part check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		if didDelete {
			deleted++
		}
	}
	return deleted
}
