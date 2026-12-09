// Package mailbox implements ADR-045 §4's delivery channel (issue #229
// slice 2): the untrusted mailbox that carries workload-spec envelopes
// between a tenant and the chosen Provider Agent.
//
// # Why the channel needs no trust (ADR-045 §4)
//
// The envelope is sealed to the provider's HPKE key with the lease- and
// chain-bound `info` (control-plane/internal/hybridkem), and the Agent
// verifies the spec against the finalized on-chain commitment before acting
// on it. A mailbox therefore can read nothing (ciphertext only), alter
// nothing undetected (AEAD + commitment check refuse any tampering), and
// its only power is to WITHHOLD -- which ADR-038's DeploymentTimeout
// already covers (the Agent's fail-closed abandonment). This package
// implements exactly the two operations the ADR names, with the ADR's
// bounds, and nothing else:
//
//   - PutEnvelope(lease_id, envelope): accepted only for a lease that
//     exists in finalized state, is not confirmed, is not terminal, and
//     has no envelope yet; bounded to 256 KiB (the ADR's bound).
//   - GetEnvelope(lease_id): returns the envelope (200), reports nothing
//     held (404), or reports the envelope deleted at confirmation/terminal
//     (410).
//
// # The deletion mechanism, stated honestly
//
// ADR-045 §4: "A mailbox deletes the envelope when the lease is confirmed
// or reaches a terminal state." §6 is equally clear that this "cannot be
// proved, so the design does not rely on it" -- key rotation is the
// erasure mechanism. The mechanism implemented here is the honest one for
// a service with no authority over the chain: the mailbox READS the chain
// (finalized Leases + DeployConfirmations over JSON-RPC) and deletes on
// observation --
//
//   - lazily, on every Get (a confirmed/terminal lease's envelope is
//     deleted and answered with 410 before the envelope is served);
//   - and by a background sweep (SweepOnce on a ticker, cmd/mailbox's
//     default 30 s) over every held lease, so envelopes do not linger
//     while nobody asks.
//
// A chain-read failure NEVER blocks a Get's delivery (the envelope is
// ciphertext the Agent verifies anyway; serving it on a transient RPC
// failure costs nothing and withholding is the failure mode the design
// already tolerates) -- but it DOES block a Put's acceptance (validation
// is the gate: an unverifiable lease is a refused Put, fail closed).
//
// # What a mailbox is NOT
//
// Not a queue, not an RPC bus, not storage of anything but the envelope:
// in-memory by design (a restart loses held envelopes; the ADR's threat
// model covers withholding -- the tenant re-Puts while the lease is
// unconfirmed and unfilled, and the Agent's timeout covers the rest).
// Persistence would add a durability story the ADR does not ask for; the
// in-memory bound (max leases held, refuse beyond it) keeps the service's
// resource use bounded without one. Anyone may run one -- the tenant
// itself, a Portal, a stranger (cmd/mailbox is one binary with a few
// flags).
package mailbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// MaxEnvelopeBytes is ADR-045 §4's size bound on an envelope (256 KiB).
const MaxEnvelopeBytes = 256 * 1024

// MinEnvelopeBytes is the smallest well-formed envelope: the encapsulation
// (1120) + the AEAD tag (16). A shorter body is refused at Put (it can
// never open), never stored.
const MinEnvelopeBytes = 1136

// Lease states (pallet-lease's LeaseState discriminants). The mailbox
// accepts Puts for the live states and refuses the terminal ones; the
// deletion rule (confirmed OR terminal) uses the same table.
const (
	LeaseStateCreated   = 0
	LeaseStateActive    = 1
	LeaseStateCompleted = 2
	LeaseStateExpired   = 3
	LeaseStateDisputed  = 4
)

// LeaseEncodedLen is the finalized Leases value's fixed size (provider 32 +
// consumer 32 + resource_hash 32 + start 4 + end 4 + state 1 -- the layout
// the Rust agent-chain codec pins and registrar.go's finalizedLease reads).
const LeaseEncodedLen = 105

// Errors the Server maps to HTTP statuses. Every one is a refusal, named.
var (
	// ErrBadLeaseID reports a lease id that is not a decimal u64.
	ErrBadLeaseID = errors.New("mailbox: lease id is not a decimal u64")
	// ErrTooLarge reports an envelope above the ADR's 256 KiB bound.
	ErrTooLarge = errors.New("mailbox: envelope exceeds the 256 KiB bound (ADR-045 §4)")
	// ErrTooSmall reports an envelope below the smallest well-formed size.
	ErrTooSmall = errors.New("mailbox: envelope is below the smallest well-formed size (enc 1120 + tag 16)")
	// ErrUnknownLease reports a Put for a lease the finalized chain does not have.
	ErrUnknownLease = errors.New("mailbox: lease does not exist in finalized state")
	// ErrLeaseTerminal reports a Put for a lease that is Completed or Expired.
	ErrLeaseTerminal = errors.New("mailbox: lease is terminal (Completed or Expired)")
	// ErrLeaseConfirmed reports a Put for a lease with a deploy-confirmation marker.
	ErrLeaseConfirmed = errors.New("mailbox: lease is already deploy-confirmed")
	// ErrAlreadyHeld reports a second Put for a lease the mailbox already holds.
	ErrAlreadyHeld = errors.New("mailbox: an envelope is already held for this lease")
	// ErrStoreFull reports a Put beyond the held-lease bound.
	ErrStoreFull = errors.New("mailbox: the held-lease bound is reached")
	// ErrChainUnavailable reports a validation read that could not complete
	// (a Put is refused -- validation is the gate; a Get still serves, see
	// the package doc).
	ErrChainUnavailable = errors.New("mailbox: the chain validation read failed")
)

// Store is the mailbox's in-memory envelope store: at most one envelope per
// lease, bounded by maxLeases leases.
type Store struct {
	mu        sync.Mutex
	envelopes map[uint64][]byte
	maxLeases int
}

// NewStore builds a store bounded to maxLeases held leases.
func NewStore(maxLeases int) *Store {
	if maxLeases < 1 {
		maxLeases = 1
	}
	return &Store{envelopes: map[uint64][]byte{}, maxLeases: maxLeases}
}

// Put stores the envelope for leaseID. Refusals: a second envelope for a
// lease already held (ErrAlreadyHeld), the held-lease bound (ErrStoreFull).
// Size validation is the Server's (it owns the HTTP body limits).
func (s *Store) Put(leaseID uint64, envelope []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.envelopes[leaseID]; exists {
		return ErrAlreadyHeld
	}
	if len(s.envelopes) >= s.maxLeases {
		return ErrStoreFull
	}
	stored := make([]byte, len(envelope))
	copy(stored, envelope)
	s.envelopes[leaseID] = stored
	return nil
}

// Get returns the held envelope (a copy) and whether one is held.
func (s *Store) Get(leaseID uint64) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	envelope, ok := s.envelopes[leaseID]
	if !ok {
		return nil, false
	}
	stored := make([]byte, len(envelope))
	copy(stored, envelope)
	return stored, true
}

// Delete removes any held envelope for leaseID (idempotent).
func (s *Store) Delete(leaseID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.envelopes, leaseID)
}

// LeaseIDs returns every held lease id, sorted (the sweep's walk order).
func (s *Store) LeaseIDs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.envelopes))
	for leaseID := range s.envelopes {
		ids = append(ids, leaseID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// Len is the number of held envelopes (diagnostics + tests).
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.envelopes)
}

// ChainValidator is the finalized-chain fact surface the mailbox validates
// against (the blockchainbridge RPCClient's shape, narrowed to what this
// package reads -- a test double stands in for the chain in unit tests).
type ChainValidator interface {
	// LeaseState returns the lease's state discriminant and whether the
	// lease exists at the finalized head.
	LeaseState(ctx context.Context, leaseID uint64) (state byte, exists bool, err error)
	// Confirmed reports whether DeployConfirmations[leaseID] carries a
	// non-zero confirmation block.
	Confirmed(ctx context.Context, leaseID uint64) (bool, error)
}

// RPCValidator validates against a real chain over JSON-RPC (the same
// finalized-read pattern registrar.go uses: the finalized head's hash is
// the block argument of every read).
type RPCValidator struct {
	rpc *blockchainbridge.RPCClient
}

// NewRPCValidator builds the chain validator over the bridge's RPC client.
func NewRPCValidator(rpc *blockchainbridge.RPCClient) *RPCValidator {
	return &RPCValidator{rpc: rpc}
}

// LeaseState reads pallet_lease::Leases[lease_id] at the finalized head.
func (v *RPCValidator) LeaseState(ctx context.Context, leaseID uint64) (byte, bool, error) {
	head, err := v.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("%w: finalized head: %v", ErrChainUnavailable, err)
	}
	value, found, err := v.rpc.Storage(ctx, blockchainbridge.LeaseStorageKey(leaseID), head)
	if err != nil {
		return 0, false, fmt.Errorf("%w: Leases read: %v", ErrChainUnavailable, err)
	}
	if !found {
		return 0, false, nil
	}
	if len(value) != LeaseEncodedLen {
		return 0, false, fmt.Errorf("%w: Leases[%d] is %d bytes, expected exactly %d",
			ErrChainUnavailable, leaseID, len(value), LeaseEncodedLen)
	}
	// The state discriminant is the value's last byte (the layout's fixed
	// tail: provider 32 + consumer 32 + resource_hash 32 + start 4 + end 4 + state 1).
	return value[LeaseEncodedLen-1], true, nil
}

// Confirmed reads pallet_scheduling::DeployConfirmations[lease_id]: absent
// or zero = unconfirmed (the ValueQuery default the pallet documents).
func (v *RPCValidator) Confirmed(ctx context.Context, leaseID uint64) (bool, error) {
	head, err := v.rpc.FinalizedHead(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: finalized head: %v", ErrChainUnavailable, err)
	}
	value, found, err := v.rpc.Storage(ctx, blockchainbridge.DeployConfirmationsStorageKey(leaseID), head)
	if err != nil {
		return false, fmt.Errorf("%w: DeployConfirmations read: %v", ErrChainUnavailable, err)
	}
	if !found || len(value) == 0 {
		return false, nil
	}
	if len(value) != 4 {
		return false, fmt.Errorf("%w: DeployConfirmations[%d] is %d bytes, expected exactly 4",
			ErrChainUnavailable, leaseID, len(value))
	}
	return binary.LittleEndian.Uint32(value) != 0, nil
}

// Logger is the minimal logging surface (slog.Logger satisfies it; tests
// inject a recorder).
type Logger interface {
	Warn(msg string, args ...any)
	Info(msg string, args ...any)
}

// Server is the mailbox's HTTP surface: the two ADR-045 §4 operations.
type Server struct {
	store     *Store
	validator ChainValidator
	log       Logger
}

// NewServer builds the mailbox server.
func NewServer(store *Store, validator ChainValidator, log Logger) *Server {
	return &Server{store: store, validator: validator, log: log}
}

// Handler returns the HTTP handler: PUT/GET /envelopes/{lease_id}. Any
// other path or method is refused (the surface is exactly the two
// operations).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/envelopes/", func(w http.ResponseWriter, r *http.Request) {
		leaseID, err := leaseIDFromPath(r.URL.Path)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		switch r.Method {
		case http.MethodPut:
			s.putEnvelope(w, r, leaseID)
		case http.MethodGet:
			s.getEnvelope(w, r, leaseID)
		default:
			w.Header().Set("Allow", "GET, PUT")
			writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET and PUT only")
		}
	})
	return mux
}

func leaseIDFromPath(path string) (uint64, error) {
	const prefix = "/envelopes/"
	if !strings.HasPrefix(path, prefix) {
		return 0, ErrBadLeaseID
	}
	remainder := strings.TrimPrefix(path, prefix)
	if remainder == "" || strings.Contains(remainder, "/") {
		return 0, ErrBadLeaseID
	}
	value, err := strconv.ParseUint(remainder, 10, 64)
	if err != nil {
		return 0, ErrBadLeaseID
	}
	return value, nil
}

// putEnvelope implements PutEnvelope's acceptance rules (ADR-045 §4): the
// lease exists in finalized state, is not confirmed, is not terminal, has
// no envelope yet, and the body is within the size bound. A chain read that
// cannot complete refuses the Put (validation is the gate -- fail closed);
// a Get is not blocked by the same failure (the package doc's deletion note).
func (s *Server) putEnvelope(w http.ResponseWriter, r *http.Request, leaseID uint64) {
	body, err := readBoundedBody(r, MaxEnvelopeBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if len(body) < MinEnvelopeBytes {
		writeError(w, http.StatusBadRequest, ErrTooSmall.Error())
		return
	}
	state, exists, err := s.validator.LeaseState(r.Context(), leaseID)
	if err != nil {
		s.log.Warn("PutEnvelope validation failed (chain unavailable); refusing",
			"lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, ErrUnknownLease.Error())
		return
	}
	if state == LeaseStateCompleted || state == LeaseStateExpired {
		writeError(w, http.StatusConflict, ErrLeaseTerminal.Error())
		return
	}
	confirmed, err := s.validator.Confirmed(r.Context(), leaseID)
	if err != nil {
		s.log.Warn("PutEnvelope validation failed (chain unavailable); refusing",
			"lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if confirmed {
		writeError(w, http.StatusConflict, ErrLeaseConfirmed.Error())
		return
	}
	if err := s.store.Put(leaseID, body); err != nil {
		status := http.StatusConflict
		if errors.Is(err, ErrStoreFull) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	s.log.Info("PutEnvelope accepted",
		"lease_id", leaseID, "bytes", len(body),
		"lease_state", state, "held", s.store.Len())
	w.WriteHeader(http.StatusOK)
}

// getEnvelope implements GetEnvelope: the held envelope (200), nothing held
// (404), or deleted-at-confirmation/terminal (410). The lazy deletion check
// runs before serving: a confirmed or terminal lease's envelope is deleted
// and answered 410 (ADR-045 §4). A chain-read failure here serves the
// envelope anyway -- the deletion is best-effort by design (ADR-045 §6:
// "this cannot be proved, so the design does not rely on it"), and the
// envelope is ciphertext the Agent verifies regardless.
func (s *Server) getEnvelope(w http.ResponseWriter, r *http.Request, leaseID uint64) {
	envelope, held := s.store.Get(leaseID)
	if !held {
		writeError(w, http.StatusNotFound, "mailbox holds no envelope for this lease")
		return
	}
	deleted, err := s.deleteIfDone(r.Context(), leaseID)
	if err != nil {
		s.log.Warn("GetEnvelope deletion check failed (chain unavailable); serving the envelope anyway",
			"lease_id", leaseID, "err", err)
	} else if deleted {
		s.log.Info("GetEnvelope: lease confirmed or terminal; envelope deleted",
			"lease_id", leaseID)
		writeError(w, http.StatusGone, "the lease is confirmed or terminal; the envelope was deleted (ADR-045 §4)")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(envelope)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(envelope)
}

// deleteIfDone deletes the held envelope for leaseID when the finalized
// chain says the lease is confirmed or terminal (or gone -- an abandoned
// lease has nothing to hold for); returns whether it deleted.
func (s *Server) deleteIfDone(ctx context.Context, leaseID uint64) (bool, error) {
	state, exists, err := s.validator.LeaseState(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if !exists || state == LeaseStateCompleted || state == LeaseStateExpired {
		s.store.Delete(leaseID)
		return true, nil
	}
	confirmed, err := s.validator.Confirmed(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if confirmed {
		s.store.Delete(leaseID)
		return true, nil
	}
	return false, nil
}

// SweepOnce is one background reaper pass: every held lease is checked
// against the finalized chain and deleted when confirmed or terminal (the
// ADR's deletion rule, applied without waiting for a Get). Chain-read
// failures are logged and skipped (the next sweep retries). Returns the
// number deleted.
func (s *Server) SweepOnce(ctx context.Context) int {
	deleted := 0
	for _, leaseID := range s.store.LeaseIDs() {
		didDelete, err := s.deleteIfDone(ctx, leaseID)
		if err != nil {
			s.log.Warn("sweep: deletion check failed; retrying on the next sweep",
				"lease_id", leaseID, "err", err)
			continue
		}
		if didDelete {
			deleted++
		}
	}
	return deleted
}

// RunSweeper runs SweepOnce on the given interval until ctx is done (the
// background half of the deletion mechanism).
func (s *Server) RunSweeper(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if deleted := s.SweepOnce(ctx); deleted > 0 {
				s.log.Info("sweep deleted envelopes for confirmed/terminal leases",
					"deleted", deleted, "held", s.store.Len())
			}
		}
	}
}

// readBoundedBody reads at most limit+1 bytes (the +1 detects the overflow
// without buffering it) and refuses anything above limit.
func readBoundedBody(r *http.Request, limit int) ([]byte, error) {
	limited := &io.LimitedReader{R: r.Body, N: int64(limit) + 1}
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("mailbox: body read: %w", err)
	}
	if len(body) > limit {
		return nil, ErrTooLarge
	}
	return body, nil
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintln(w, message)
}
