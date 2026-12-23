package mailbox

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/endpointrecord"
)

// ADR-013 amendment §2: provider-scoped endpoint records, separate from the
// lease-scoped mailboxes. The record is provider-signed and verified here
// before it is kept; a validator verifies it again when it reads it.
//
//	PUT /endpoint-records/{provider_public_key_hex}   body: the wire record
//	GET /endpoint-records/{provider_public_key_hex}   body: the newest record
//
// One record per provider key. Ordering is by signed_at alone: a PUT whose
// signed_at is not newer than the held one is refused (409), except that the
// identical bytes again are accepted (204), so an Agent re-sending its current
// record refills a restarted mailbox. Records expire one day after signed_at;
// expired records are removed before the store reports itself full (KS1).
//
// Admission reads no chain per request (KS4). A provider list (every registered
// provider and its finalized status) is read by RunProviderRefresh once per
// ProviderListInterval. A PUT is admitted only if its key is Verified or Active
// in the list. If the list cannot be read, the last one is kept for at most
// maxProviderListAge; after that every PUT is refused until a read succeeds.
// A provider that joins waits at most one interval, which the Agent's
// 300 s resend covers. Until the first successful read the store refuses all.
//
// Each source may send 30 PUTs per minute; IPv6 sources are counted per /64.
// A PUT now costs a signature check and a map lookup, not a registry read.
//
// The store is in memory. Agents re-send every 300 s, which bounds how long an
// empty store can accept an old, still valid record from anyone.
//
// Refusals: 400 malformed path or key mismatch, 403 the record does not verify
// or its key is not a Verified or Active provider, 404 no record (503 while AbsenceCounts is false), 409 stale,
// 413 over the size bound, 422 refused by the format rules, 429 too many PUTs
// from one source, 503 the provider list cannot be trusted, 507 the store is full.

const (
	endpointRecordsPathBase = "/endpoint-records/"
	// MaxEndpointRecords bounds the store: one record per provider key.
	MaxEndpointRecords = 4096
	// ProviderListInterval is how often the provider list is re-read.
	ProviderListInterval = 60 * time.Second
	// maxProviderListAge is how long a kept list still admits records.
	maxProviderListAge = 5 * time.Minute
	// maxPutsPerSourcePerMinute is the per-source PUT budget.
	maxPutsPerSourcePerMinute = 30
	// maxTrackedSources bounds the rate-limit table.
	maxTrackedSources = 10000
)

var (
	ErrRecordStale     = errors.New("mailbox: the record is not newer than the one held")
	ErrTooManyRecords  = errors.New("mailbox: the endpoint record store is full")
	ErrProviderUnknown = errors.New("mailbox: the record's key is not a registered provider")
	ErrProviderNotLive = errors.New("mailbox: the record's key is not a Verified or Active provider")
	ErrRegistryDown    = errors.New("mailbox: the provider list cannot be trusted at the moment")
	ErrRecordTooLarge  = errors.New("mailbox: the endpoint record is larger than the bound")
	ErrKeyMismatch     = errors.New("mailbox: the record's key does not match the path")
	ErrTooManyPuts     = errors.New("mailbox: too many endpoint record PUTs from this source")
)

// ProviderStatus values, as the ProviderRegistry pallet orders them.
const (
	ProviderStatusVerified uint8 = 1
	ProviderStatusActive   uint8 = 2
)

// ProviderSource reads every registered provider's finalized status, keyed by
// the key the provider signs with (its account until it rotates). It is called
// from RunProviderRefresh, never per request.
type ProviderSource func() (map[[32]byte]uint8, error)

// EndpointRecordStore keeps the newest verified record per provider key.
type EndpointRecordStore struct {
	mu           sync.Mutex
	chainGenesis [32]byte
	now          func() uint64
	clock        func() time.Time
	records      map[[32]byte][]byte
	signedAt     map[[32]byte]uint64
	providers    map[[32]byte]uint8
	providersAt  time.Time
	puts         map[string][]time.Time
	// liveSince and warmup (RR10a, RR10c, RR15): a GET for a key the store does not
	// hold answers 404 only once the store could accept that key's PUT for the whole
	// warmup, and 503 before that. liveSince is, per key, since when a usable list
	// has it Verified or Active. A key that is not live, a new provider, a key just
	// rotated to, and every key after a start or an outage have no 404 yet: their
	// PUTs were refused, so a missing record says nothing about the provider.
	liveSince map[[32]byte]time.Time
	warmup    time.Duration
}

// NewEndpointRecordStore returns an empty store for one chain. It refuses
// every record until RefreshProviders has read the provider list once.
func NewEndpointRecordStore(chainGenesis [32]byte) *EndpointRecordStore {
	return &EndpointRecordStore{
		chainGenesis: chainGenesis,
		now:          func() uint64 { return uint64(time.Now().Unix()) },
		clock:        time.Now,
		records:      map[[32]byte][]byte{},
		signedAt:     map[[32]byte]uint64{},
		providers:    map[[32]byte]uint8{},
		puts:         map[string][]time.Time{},
		liveSince:    map[[32]byte]time.Time{},
	}
}

// SetWarmup sets how long the store must have been able to accept a key's record
// before a missing one answers 404 rather than 503 (RR10a, RR10c, RR15). Zero
// disables it, for a dev run that must not wait.
func (s *EndpointRecordStore) SetWarmup(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.warmup = d
}

// AbsenceCounts reports whether a missing record for key means that its provider
// published none here: the store could have taken it for the whole warm-up, and has
// room for it now (RR16).
func (s *EndpointRecordStore) AbsenceCounts(key [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.warmup <= 0 {
		return true
	}
	since, live := s.liveSince[key]
	if !live || !s.listUsableLocked() || s.clock().Sub(since) < s.warmup {
		return false
	}
	if len(s.records) >= MaxEndpointRecords {
		s.evictExpiredLocked(s.now())
	}
	return len(s.records) < MaxEndpointRecords
}

// listUsableLocked reports whether the held provider list still admits records.
// Caller holds s.mu.
func (s *EndpointRecordStore) listUsableLocked() bool {
	return !s.providersAt.IsZero() && s.clock().Sub(s.providersAt) <= maxProviderListAge
}

// RefreshProviders reads the provider list through src and, on success,
// replaces the list. On failure the last list is kept; its age decides whether
// it still admits records.
func (s *EndpointRecordStore) RefreshProviders(src ProviderSource) error {
	if src == nil {
		return ErrRegistryDown
	}
	providers, err := src()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, usable := s.clock(), s.listUsableLocked()
	liveSince := make(map[[32]byte]time.Time, len(providers))
	for key, status := range providers {
		if !statusLive(status) {
			continue
		}
		liveSince[key] = now
		if since, ok := s.liveSince[key]; ok && usable {
			liveSince[key] = since
		}
	}
	s.liveSince = liveSince
	s.providers = providers
	s.providersAt = now
	return nil
}

// RunProviderRefresh reads the list at once and then every ProviderListInterval
// until stop is closed. A failed read keeps the last list (see RefreshProviders).
// MR2: the first failure of an outage is logged with its error, and the first
// successful read after it (and the first read at all) is logged, so an outage
// is visible rather than silent.
func (s *EndpointRecordStore) RunProviderRefresh(stop <-chan struct{}, src ProviderSource) {
	failing, seen := false, false
	refresh := func() {
		err := s.RefreshProviders(src)
		if err != nil {
			if !failing {
				slog.Warn("endpoint records: provider list read failed; keeping the last list", "error", err)
			}
			failing = true
			return
		}
		if failing || !seen {
			slog.Info("endpoint records: provider list read ok")
		}
		failing, seen = false, true
	}
	refresh()
	ticker := time.NewTicker(ProviderListInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			refresh()
		}
	}
}

func statusLive(status uint8) bool {
	return status == ProviderStatusVerified || status == ProviderStatusActive
}

// providerLive checks key against the held list. It reads no chain.
func (s *EndpointRecordStore) providerLive(key [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.listUsableLocked() {
		return ErrRegistryDown
	}
	status, found := s.providers[key]
	if !found {
		return ErrProviderUnknown
	}
	if !statusLive(status) {
		return ErrProviderNotLive
	}
	return nil
}

// Put verifies wire and keeps it if it is the newest for its provider key.
// want, when set, is the key the record must belong to (the PUT path): a
// record filed under another key is refused before anything is stored.
func (s *EndpointRecordStore) Put(wire []byte, want *[32]byte) ([32]byte, error) {
	var zero [32]byte
	if len(wire) > endpointrecord.MaxRecordBytes {
		return zero, ErrRecordTooLarge
	}
	rec, err := endpointrecord.Verify(wire, s.chainGenesis, s.now())
	if err != nil {
		return zero, err
	}
	if want != nil && *want != rec.ProviderPublicKey {
		return zero, ErrKeyMismatch
	}
	if err := s.providerLive(rec.ProviderPublicKey); err != nil {
		return zero, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.signedAt[rec.ProviderPublicKey]; ok {
		if rec.SignedAt == held && bytes.Equal(s.records[rec.ProviderPublicKey], wire) {
			return rec.ProviderPublicKey, nil
		}
		if rec.SignedAt <= held {
			return zero, ErrRecordStale
		}
	} else if len(s.records) >= MaxEndpointRecords {
		// KS1: a full store first gives up its expired records.
		s.evictExpiredLocked(s.now())
		if len(s.records) >= MaxEndpointRecords {
			return zero, ErrTooManyRecords
		}
	}
	s.records[rec.ProviderPublicKey] = append([]byte(nil), wire...)
	s.signedAt[rec.ProviderPublicKey] = rec.SignedAt
	return rec.ProviderPublicKey, nil
}

// evictExpiredLocked removes records past their lifetime. Caller holds s.mu.
func (s *EndpointRecordStore) evictExpiredLocked(now uint64) {
	for key, signed := range s.signedAt {
		if expired(signed, now) {
			delete(s.records, key)
			delete(s.signedAt, key)
		}
	}
}

func expired(signedAt, now uint64) bool {
	return now > signedAt && now-signedAt > endpointrecord.MaxLifetimeSecs
}

// Get returns a copy of the newest unexpired record for key, if one is held.
func (s *EndpointRecordStore) Get(key [32]byte) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, ok := s.records[key]
	if !ok || expired(s.signedAt[key], s.now()) {
		return nil, false
	}
	return append([]byte(nil), wire...), true
}

// allowPut counts a PUT from source in the last minute and reports whether it
// is within budget. The table is bounded: when it is full and source is new,
// it is cleared, which loosens the limit only for a moment.
func (s *EndpointRecordStore) allowPut(source string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	recent := make([]time.Time, 0, maxPutsPerSourcePerMinute)
	for _, at := range s.puts[source] {
		if now.Sub(at) < time.Minute {
			recent = append(recent, at)
		}
	}
	if len(recent) >= maxPutsPerSourcePerMinute {
		s.puts[source] = recent
		return false
	}
	if _, ok := s.puts[source]; !ok && len(s.puts) >= maxTrackedSources {
		s.puts = map[string][]time.Time{}
	}
	s.puts[source] = append(recent, now)
	return true
}

// EnableEndpointRecords turns the endpoint-record route on. Off by default.
// The caller also runs RunProviderRefresh on the returned store.
func (s *Server) EnableEndpointRecords(chainGenesis [32]byte) *EndpointRecordStore {
	s.endpoints = NewEndpointRecordStore(chainGenesis)
	return s.endpoints
}

// sourceOf names the budget bucket for a request: the IPv4 address, or the
// IPv6 /64 that contains it.
func sourceOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return host
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

func (s *Server) endpointRecordsHandler(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, endpointRecordsPathBase)
	keyBytes, err := hex.DecodeString(rest)
	if err != nil || len(keyBytes) != 32 {
		writeError(w, http.StatusBadRequest, "the path is /endpoint-records/{32-byte public key, hex}")
		return
	}
	var key [32]byte
	copy(key[:], keyBytes)
	switch r.Method {
	case http.MethodGet:
		wire, ok := s.endpoints.Get(key)
		if !ok {
			if !s.endpoints.AbsenceCounts(key) {
				// RR10a, RR15: not a verdict. The validator reads 503 as a failure and waits.
				w.Header().Set("Retry-After", "60")
				writeError(w, http.StatusServiceUnavailable, "the endpoint-record store has not been able to accept this provider's record for long enough; no verdict yet")
				return
			}
			writeError(w, http.StatusNotFound, "no endpoint record for this provider")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(wire)
	case http.MethodPut:
		if !s.endpoints.allowPut(sourceOf(r)) {
			writeEndpointError(w, ErrTooManyPuts)
			return
		}
		wire, err := io.ReadAll(io.LimitReader(r.Body, endpointrecord.MaxRecordBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "the body could not be read")
			return
		}
		if _, err := s.endpoints.Put(wire, &key); err != nil {
			writeEndpointError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "endpoint records support GET and PUT only")
	}
}

func writeEndpointError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrKeyMismatch):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrRecordTooLarge), errors.Is(err, endpointrecord.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, ErrRecordStale):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrTooManyRecords):
		writeError(w, http.StatusInsufficientStorage, err.Error())
	case errors.Is(err, ErrTooManyPuts):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, ErrProviderUnknown), errors.Is(err, ErrProviderNotLive),
		errors.Is(err, endpointrecord.ErrBadSignature), errors.Is(err, endpointrecord.ErrBadKey):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrRegistryDown):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	}
}
