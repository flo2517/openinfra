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

// The ingress declaration route (ADR-069 Amendment 5, section 3a): PUT and GET on
// /envelopes/{lease_id}/ingress/{slot}, slot 0 to 3.
//
//   - PUT: the lease exists and is not terminal. The PUT signature and the frame signature
//     both verify against the lease's consumer, before anything is stored. The frame names its
//     own slot and lease (both signed), so it must match the route's slot. Its revision must be
//     strictly later than the slot's revision floor. Any other PUT is refused with 409.
//   - The revision floor of a slot survives the frame's expiry and is cleared only when the
//     lease ends, so an old declaration cannot come back after a withdrawal.
//   - GET: the held frame (200), nothing held or an expired one (404), or the lease ended
//     (410; the lease's slots are deleted).
//   - The mailbox learns neither the gateway nor the declaration: the content is sealed to the
//     Agent. A withdrawal is a later revision of the same slot, so it reaches the Agent the same way.

const (
	// MaxIngressBytes bounds one declaration frame (section 3a: 8 KiB per declaration).
	MaxIngressBytes = 8 << 10
	// maxIngressLifetime is the longest a frame may run from now: one day, the lifetime a
	// declaration has in the amendment (MaxIngressExpiryBlocks, 28800 blocks of 3 s).
	maxIngressLifetime = 24 * 3600
	// defaultIngressLeases and defaultIngressPerConsumer bound the store (as for the layers).
	defaultIngressLeases      = 1024
	defaultIngressPerConsumer = 16
)

// Ingress errors, each a named refusal.
var (
	// ErrIngressSlot reports a frame whose signed slot is not the route's slot.
	ErrIngressSlot = errors.New("mailbox: the declaration's slot is signed inside the frame and must match the route")
	// ErrIngressFrame reports a PUT body that is not a well-formed ingress frame.
	ErrIngressFrame = errors.New("mailbox: the declaration is not a well-formed ingress frame")
	// ErrIngressSignature reports a frame that does not verify against the lease's consumer.
	ErrIngressSignature = errors.New("mailbox: the declaration's signature does not verify against the lease's consumer")
	// ErrIngressRevision reports a revision not later than the slot's revision floor.
	ErrIngressRevision = errors.New("mailbox: a declaration replaces its slot only with a later revision (section 3a)")
	// ErrIngressExpired reports a frame whose not_after has already passed.
	ErrIngressExpired = errors.New("mailbox: the declaration's not_after has already passed")
	// ErrIngressLifetime reports a not_after beyond the route's maximum lifetime.
	ErrIngressLifetime = errors.New("mailbox: the declaration's not_after is beyond the maximum lifetime (one day)")
	// ErrIngressNotAfter reports a frame whose not_after is earlier than one the slot already held:
	// a withdrawal must last at least as long as every earlier frame of its slot.
	ErrIngressNotAfter = errors.New("mailbox: a declaration's not_after may not be earlier than the slot's earlier frames")
	// ErrIngressConsumerLimit reports a consumer already holding its share of leases.
	ErrIngressConsumerLimit = errors.New("mailbox: this consumer already holds its maximum number of declaration leases")
	// ErrIngressConsumer reports a write by an account other than the lease's consumer.
	ErrIngressConsumer = errors.New("mailbox: only the lease's consumer may write its declarations")
)

// IngressPath splits /envelopes/{lease_id}/ingress/{slot}. ok is false for any other path.
func IngressPath(path string) (leaseID uint64, slot uint8, ok bool) {
	const marker = "/ingress/"
	i := strings.LastIndex(path, marker)
	if i < 0 {
		return 0, 0, false
	}
	leaseID, err := leaseIDFromPath(path[:i])
	if err != nil {
		return 0, 0, false
	}
	n, err := strconv.ParseUint(path[i+len(marker):], 10, 8)
	if err != nil || n >= envelopesig.IngressSlots {
		return 0, 0, false
	}
	return leaseID, uint8(n), true
}

type ingressSlot struct {
	// signer is the key the slot's floors were set under (ADR-045 Amendment 12): a replaced key's floors do not
	// hold back the key in force, whose first frame starts anew.
	signer [32]byte
	// revision is the slot's floor: the highest revision accepted, kept until the lease ends.
	revision uint64
	// lastNotAfter is the latest not_after the slot has accepted; a later frame may not be shorter.
	lastNotAfter uint64
	frame        []byte
	notAfter     uint64
	held         bool
}

type ingressLease struct {
	consumer [32]byte
	slots    [envelopesig.IngressSlots]ingressSlot
}

// IngressStore holds up to four declaration frames per lease, bounded by maxLeases leases and
// by maxPerConsumer leases per consumer account.
type IngressStore struct {
	mu          sync.Mutex
	leases      map[uint64]*ingressLease
	maxLeases   int
	maxPerOwner int
}

// NewIngressStore returns an empty store with these bounds.
func NewIngressStore(maxLeases, maxPerConsumer int) *IngressStore {
	return &IngressStore{leases: make(map[uint64]*ingressLease), maxLeases: maxLeases, maxPerOwner: maxPerConsumer}
}

// Put holds a frame in its slot. The revision must be later than the slot's floor, and the
// consumer must be the lease's consumer. Refusals leave the store unchanged.
func (st *IngressStore) Put(leaseID uint64, slot uint8, consumer [32]byte, revision, notAfter uint64, frame []byte) error {
	return st.PutFor(leaseID, slot, consumer, [32]byte{}, revision, notAfter, frame)
}

// PutFor is Put for a frame signed by signer (ADR-045 Amendment 12). A slot's floors set under another key are the
// replaced key's: they start again at zero for the key in force.
func (st *IngressStore) PutFor(leaseID uint64, slot uint8, consumer, signer [32]byte, revision, notAfter uint64, frame []byte) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	lease := st.leases[leaseID]
	if lease == nil {
		if len(st.leases) >= st.maxLeases {
			return ErrStoreFull
		}
		owned := 0
		for _, held := range st.leases {
			if held.consumer == consumer {
				owned++
			}
		}
		if owned >= st.maxPerOwner {
			return ErrIngressConsumerLimit
		}
		lease = &ingressLease{consumer: consumer}
		st.leases[leaseID] = lease
	}
	if lease.consumer != consumer {
		return ErrIngressConsumer
	}
	s := &lease.slots[slot]
	if s.signer != signer {
		*s = ingressSlot{signer: signer}
	}
	if revision <= s.revision {
		return ErrIngressRevision
	}
	if notAfter < s.lastNotAfter {
		return ErrIngressNotAfter
	}
	s.revision = revision
	s.lastNotAfter = notAfter
	s.frame = frame
	s.notAfter = notAfter
	s.held = true
	return nil
}

// Get returns the frame held in a slot, if any and not expired at now.
func (st *IngressStore) Get(leaseID uint64, slot uint8, now uint64) (frame []byte, notAfter uint64, held bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	lease := st.leases[leaseID]
	if lease == nil {
		return nil, 0, false
	}
	s := &lease.slots[slot]
	if !s.held {
		return nil, 0, false
	}
	if s.notAfter <= now {
		s.held, s.frame = false, nil // the frame ends; its revision floor stays
		return nil, 0, false
	}
	return s.frame, s.notAfter, true
}

// DeleteLease drops every slot of a lease, its revision floors included (the lease ended).
func (st *IngressStore) DeleteLease(leaseID uint64) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.leases[leaseID]; !ok {
		return false
	}
	delete(st.leases, leaseID)
	return true
}

// Bytes is the size of the frames held.
func (st *IngressStore) Bytes() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	total := 0
	for _, lease := range st.leases {
		for i := range lease.slots {
			if lease.slots[i].held {
				total += len(lease.slots[i].frame)
			}
		}
	}
	return total
}

// Len is the number of leases with at least one slot written.
func (st *IngressStore) Len() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.leases)
}

// ConfigureIngress serves the declaration route with these bounds; off until called (the
// route answers 404). It replaces the store, so it is called before the server serves.
func (s *Server) ConfigureIngress(maxLeases, maxPerConsumer int) error {
	if maxLeases < 1 || maxPerConsumer < 1 {
		return errors.New("mailbox: the declaration bounds must be at least 1")
	}
	s.ingress = NewIngressStore(maxLeases, maxPerConsumer)
	return nil
}

// ingressRoute serves /envelopes/{lease_id}/ingress/{slot}.
func (s *Server) ingressRoute(w http.ResponseWriter, r *http.Request, leaseID uint64, slot uint8) {
	switch r.Method {
	case http.MethodPut:
		s.putIngress(w, r, leaseID, slot)
	case http.MethodGet:
		s.getIngress(w, r, leaseID, slot)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET and PUT on a declaration slot only")
	}
}

// putIngress implements the declaration PUT's acceptance rules (see the file's doc).
func (s *Server) putIngress(w http.ResponseWriter, r *http.Request, leaseID uint64, slot uint8) {
	signature, err := parseSignatureHeader(r.Header.Get(SignatureHeader))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body, err := readBoundedBody(r, MaxIngressBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if len(body) <= envelopesig.IngressFrameHeaderLen {
		writeError(w, http.StatusBadRequest, ErrIngressFrame.Error())
		return
	}
	ctx, proven, ok := s.provePut(w, r, leaseID)
	if !ok {
		return
	}
	facts, exists, signer, err := s.validator.LeaseSigner(ctx, leaseID)
	if err != nil {
		s.log.Warn("PutIngress validation failed (chain unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, ErrUnknownLease.Error())
		return
	}
	over, err := leaseOver(r.Context(), s.validator, facts)
	if err != nil {
		s.log.Warn("PutIngress validation failed (finalized head unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if over {
		writeError(w, http.StatusConflict, ErrLeaseTerminal.Error())
		return
	}
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.log.Warn("PutIngress validation failed (genesis unavailable); refusing", "lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !envelopesig.IngressDeclaration.VerifyPut(genesis, leaseID, body, signer, signature) {
		s.log.Warn("PutIngress refused: the PUT signature does not verify against the lease's consumer", "lease_id", leaseID)
		writeError(w, http.StatusForbidden, ErrIngressConsumer.Error())
		return
	}
	proven()
	frame, ok := envelopesig.VerifyIngressFrame(genesis, leaseID, signer, body)
	if !ok {
		writeError(w, http.StatusForbidden, ErrIngressSignature.Error())
		return
	}
	if frame.Slot != slot {
		writeError(w, http.StatusBadRequest, ErrIngressSlot.Error())
		return
	}
	now := uint64(time.Now().Unix())
	if frame.NotAfter <= now {
		writeError(w, http.StatusBadRequest, ErrIngressExpired.Error())
		return
	}
	if frame.NotAfter > now+maxIngressLifetime {
		writeError(w, http.StatusBadRequest, ErrIngressLifetime.Error())
		return
	}
	if err := s.admit(len(body), func() error {
		return s.ingress.PutFor(leaseID, slot, facts.Consumer, signer, frame.Revision, frame.NotAfter, body)
	}); err != nil {
		status := http.StatusConflict
		switch {
		case errors.Is(err, ErrStoreFull), errors.Is(err, ErrByteBudget):
			status = http.StatusServiceUnavailable
		case errors.Is(err, ErrIngressConsumerLimit):
			status = http.StatusTooManyRequests
		case errors.Is(err, ErrIngressConsumer):
			status = http.StatusForbidden
		case errors.Is(err, ErrIngressNotAfter):
			status = http.StatusBadRequest
		}
		writeError(w, status, err.Error())
		return
	}
	s.log.Info("PutIngress accepted", "lease_id", leaseID, "slot", slot, "revision", frame.Revision, "bytes", len(body))
	w.WriteHeader(http.StatusOK)
}

// getIngress serves the frame held in a slot, or refuses it when it has expired or the lease ended.
func (s *Server) getIngress(w http.ResponseWriter, r *http.Request, leaseID uint64, slot uint8) {
	now := uint64(time.Now().Unix())
	frame, _, held := s.ingress.Get(leaseID, slot, now)
	if !held {
		writeError(w, http.StatusNotFound, "mailbox holds no declaration in this slot")
		return
	}
	facts, exists, err := s.validator.Lease(r.Context(), leaseID)
	var over bool
	if err == nil && exists {
		over, err = leaseOver(r.Context(), s.validator, facts)
	}
	switch {
	case err != nil:
		s.log.Warn("GetIngress ended-lease check failed (chain unavailable); serving the frame anyway", "lease_id", leaseID, "err", err)
	case !exists || over:
		s.ingress.DeleteLease(leaseID)
		writeError(w, http.StatusGone, "the lease has ended; its declarations were deleted (section 3a)")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(frame)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame)
}

// sweepIngress drops the expired frames of every slot and every lease the chain says has
// ended, floors included (LH21: an ended lease's slots do not wait for a GET). It returns the
// number of leases and frames removed. A lease whose check fails is kept for the next sweep.
func (s *Server) sweepIngress(ctx context.Context, chain ChainValidator) int {
	if s.ingress == nil {
		return 0
	}
	now := uint64(time.Now().Unix())
	removed := s.ingress.ExpireFrames(now)
	for _, leaseID := range s.ingress.LeaseIDs() {
		facts, exists, err := chain.Lease(ctx, leaseID)
		if err != nil {
			s.log.Warn("sweep: declaration check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
			continue
		}
		over := !exists
		if exists {
			over, err = leaseOver(ctx, chain, facts)
			if err != nil {
				s.log.Warn("sweep: declaration end check failed; retrying on the next sweep", "lease_id", leaseID, "err", err)
				continue
			}
		}
		if over {
			if s.ingress.DeleteLease(leaseID) {
				removed++
			}
		}
	}
	return removed
}

// ExpireFrames drops the frames whose not_after has passed at now, keeping each slot's floor.
func (st *IngressStore) ExpireFrames(now uint64) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	removed := 0
	for _, lease := range st.leases {
		for i := range lease.slots {
			s := &lease.slots[i]
			if s.held && s.notAfter <= now {
				s.held, s.frame = false, nil
				removed++
			}
		}
	}
	return removed
}

// LeaseIDs lists the leases the store holds.
func (st *IngressStore) LeaseIDs() []uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	ids := make([]uint64, 0, len(st.leases))
	for id := range st.leases {
		ids = append(ids, id)
	}
	return ids
}
