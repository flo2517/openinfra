package mailbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeValidator is the ChainValidator double: scripted per-lease facts.
type fakeValidator struct {
	mu         sync.Mutex
	states     map[uint64]byte
	exists     map[uint64]bool
	confirmed  map[uint64]bool
	failReads  bool
	stateReads int
}

func newFakeValidator() *fakeValidator {
	return &fakeValidator{
		states:    map[uint64]byte{},
		exists:    map[uint64]bool{},
		confirmed: map[uint64]bool{},
	}
}

func (v *fakeValidator) withLease(leaseID uint64, state byte, confirmed bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.exists[leaseID] = true
	v.states[leaseID] = state
	v.confirmed[leaseID] = confirmed
}

func (v *fakeValidator) LeaseState(_ context.Context, leaseID uint64) (byte, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.stateReads++
	if v.failReads {
		return 0, false, ErrChainUnavailable
	}
	state, ok := v.states[leaseID]
	return state, v.exists[leaseID] && ok, nil
}

func (v *fakeValidator) Confirmed(_ context.Context, leaseID uint64) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failReads {
		return false, ErrChainUnavailable
	}
	return v.confirmed[leaseID], nil
}

type recordingLogger struct {
	mu    sync.Mutex
	warns []string
	infos []string
}

func (l *recordingLogger) Warn(msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warns = append(l.warns, msg)
}

func (l *recordingLogger) Info(msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.infos = append(l.infos, msg)
}

func testServer(t *testing.T) (*Server, *fakeValidator, *Store, *recordingLogger) {
	t.Helper()
	store := NewStore(16)
	validator := newFakeValidator()
	log := &recordingLogger{}
	return NewServer(store, validator, log), validator, store, log
}

func put(server *Server, leaseID uint64, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/envelopes/%d", leaseID), strings.NewReader(string(body)))
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func get(server *Server, leaseID uint64) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/envelopes/%d", leaseID), nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func validEnvelope() []byte {
	// The smallest well-formed shape: enc(1120) + tag(16). The content is
	// opaque to the mailbox (it never opens it) -- the bytes are the point.
	body := make([]byte, MinEnvelopeBytes)
	for i := range body {
		body[i] = byte(i % 251)
	}
	return body
}

func TestPutAcceptanceRules(t *testing.T) {
	server, validator, store, _ := testServer(t)
	envelope := validEnvelope()

	// An unknown lease: 404, nothing held.
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown lease: got %d, want 404", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("nothing may be held for an unknown lease")
	}

	// A live (Created) unconfirmed lease: accepted.
	validator.withLease(42, LeaseStateCreated, false)
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("live lease: got %d, want 200", recorder.Code)
	}
	if held, ok := store.Get(42); !ok || len(held) != len(envelope) {
		t.Fatal("the envelope must be held verbatim")
	}

	// A second Put for the same lease: 409 (already held).
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("second put: got %d, want 409", recorder.Code)
	}

	// A terminal lease: 409.
	validator.withLease(43, LeaseStateCompleted, false)
	if recorder := put(server, 43, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("terminal lease: got %d, want 409", recorder.Code)
	}
	validator.withLease(44, LeaseStateExpired, false)
	if recorder := put(server, 44, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("expired lease: got %d, want 409", recorder.Code)
	}

	// A confirmed lease: 409.
	validator.withLease(45, LeaseStateActive, true)
	if recorder := put(server, 45, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("confirmed lease: got %d, want 409", recorder.Code)
	}

	// An Active (non-terminal, unconfirmed) lease: accepted.
	validator.withLease(46, LeaseStateActive, false)
	if recorder := put(server, 46, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("active lease: got %d, want 200", recorder.Code)
	}
}

func TestPutSizeBounds(t *testing.T) {
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)

	// Above the 256 KiB bound: 413, nothing held.
	oversized := make([]byte, MaxEnvelopeBytes+1)
	if recorder := put(server, 42, oversized); recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: got %d, want 413", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("an oversized envelope must not be held")
	}

	// Below the smallest well-formed size: 400.
	if recorder := put(server, 42, make([]byte, MinEnvelopeBytes-1)); recorder.Code != http.StatusBadRequest {
		t.Fatalf("undersized: got %d, want 400", recorder.Code)
	}

	// Exactly at the bound: accepted.
	if recorder := put(server, 42, make([]byte, MaxEnvelopeBytes)); recorder.Code != http.StatusOK {
		t.Fatalf("at the bound: got %d, want 200", recorder.Code)
	}
}

func TestPutChainUnavailableRefuses(t *testing.T) {
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)
	validator.failReads = true
	if recorder := put(server, 42, validEnvelope()); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("chain unavailable: got %d, want 503", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("an unverifiable lease must not be accepted (fail closed)")
	}
}

func TestGetServesHoldsAndDeletesAtConfirmationOrTerminal(t *testing.T) {
	server, validator, store, _ := testServer(t)
	envelope := validEnvelope()
	validator.withLease(42, LeaseStateActive, false)
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put: got %d", recorder.Code)
	}

	// Nothing held for another lease: 404.
	if recorder := get(server, 99); recorder.Code != http.StatusNotFound {
		t.Fatalf("unheld: got %d, want 404", recorder.Code)
	}

	// The held envelope: 200, verbatim.
	recorder := get(server, 42)
	if recorder.Code != http.StatusOK {
		t.Fatalf("held: got %d, want 200", recorder.Code)
	}
	if recorder.Body.String() != string(envelope) {
		t.Fatal("the served envelope must be byte-verbatim")
	}

	// Confirmed: deleted + 410.
	validator.confirmed[42] = true
	if recorder := get(server, 42); recorder.Code != http.StatusGone {
		t.Fatalf("confirmed: got %d, want 410", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("a confirmed lease's envelope must be deleted")
	}

	// Terminal at Put-time is refused; a lease that BECOMES terminal while
	// held is deleted on the next Get.
	validator.withLease(43, LeaseStateActive, false)
	if recorder := put(server, 43, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put 43: got %d", recorder.Code)
	}
	validator.states[43] = LeaseStateExpired
	if recorder := get(server, 43); recorder.Code != http.StatusGone {
		t.Fatalf("terminal: got %d, want 410", recorder.Code)
	}

	// A vanished lease (abandoned): deleted + 410.
	validator.withLease(44, LeaseStateActive, false)
	if recorder := put(server, 44, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put 44: got %d", recorder.Code)
	}
	delete(validator.exists, 44)
	delete(validator.states, 44)
	if recorder := get(server, 44); recorder.Code != http.StatusGone {
		t.Fatalf("vanished: got %d, want 410", recorder.Code)
	}
}

func TestGetChainFailureStillServes(t *testing.T) {
	// The deletion is best-effort by design (ADR-045 §6): a chain read that
	// cannot complete must not withhold the envelope (the Agent verifies it
	// regardless; withholding is the failure mode the timeout covers).
	server, validator, store, log := testServer(t)
	envelope := validEnvelope()
	validator.withLease(42, LeaseStateActive, false)
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put: got %d", recorder.Code)
	}
	validator.failReads = true
	recorder := get(server, 42)
	if recorder.Code != http.StatusOK {
		t.Fatalf("chain failure on get: got %d, want 200 (serve anyway)", recorder.Code)
	}
	if recorder.Body.String() != string(envelope) {
		t.Fatal("the envelope must be served verbatim on a chain failure")
	}
	if len(log.warns) == 0 {
		t.Fatal("the chain failure must be logged, never silent")
	}
	if store.Len() != 1 {
		t.Fatal("the envelope stays held when the deletion check cannot run")
	}
}

func TestSweepDeletesConfirmedAndTerminal(t *testing.T) {
	server, validator, store, _ := testServer(t)
	envelope := validEnvelope()
	for _, leaseID := range []uint64{42, 43, 44} {
		validator.withLease(leaseID, LeaseStateActive, false)
		if recorder := put(server, leaseID, envelope); recorder.Code != http.StatusOK {
			t.Fatalf("put %d: got %d", leaseID, recorder.Code)
		}
	}
	validator.confirmed[42] = true
	validator.states[43] = LeaseStateCompleted
	// 44 stays live: it must survive the sweep.

	deleted := server.SweepOnce(context.Background())
	if deleted != 2 {
		t.Fatalf("sweep deleted %d, want 2", deleted)
	}
	if store.Len() != 1 {
		t.Fatalf("the live lease's envelope must survive; held = %d", store.Len())
	}
	if _, ok := store.Get(44); !ok {
		t.Fatal("lease 44 must still be held")
	}
}

func TestStoreBounds(t *testing.T) {
	store := NewStore(2)
	if err := store.Put(1, validEnvelope()); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(2, validEnvelope()); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(3, validEnvelope()); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("third lease: got %v, want ErrStoreFull", err)
	}
	if err := store.Put(1, validEnvelope()); !errors.Is(err, ErrAlreadyHeld) {
		t.Fatalf("re-put: got %v, want ErrAlreadyHeld", err)
	}
	store.Delete(2)
	if err := store.Put(3, validEnvelope()); err != nil {
		t.Fatalf("after a delete the bound frees: %v", err)
	}
}

func TestMethodAndPathHandling(t *testing.T) {
	server, _, _, _ := testServer(t)

	// DELETE is refused (the surface is exactly the two operations).
	request := httptest.NewRequest(http.MethodDelete, "/envelopes/42", nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("delete: got %d, want 405", recorder.Code)
	}

	// A malformed lease id: 400.
	for _, path := range []string{"/envelopes/", "/envelopes/abc", "/envelopes/1/2", "/envelopes/-1"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d, want 400", path, recorder.Code)
		}
	}
}
