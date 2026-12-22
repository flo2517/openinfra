package mailbox

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/endpointrecord"
)

// ADR-013 amendment §2: provider-scoped endpoint records, separate from the
// lease-scoped mailboxes. The record is provider-signed and verified here
// before it is kept, so the mailbox cannot forge one; a validator verifies it
// again when it reads it.
//
//	PUT /endpoint-records/{provider_public_key_hex}   body: the wire record
//	GET /endpoint-records/{provider_public_key_hex}   body: the newest record
//
// One record per provider key. Ordering is by signed_at alone: a PUT whose
// signed_at is not newer than the stored one is refused (409), never
// overwritten, except that the identical bytes again are accepted (204), so
// an Agent can re-send its current record to refill a mailbox that restarted. The store is in memory, like SecretUpdateStore; providers
// republish on a timer, so a restart costs one publication interval.
//
// Refusals: 400 malformed path or unreadable body, 403 the record does not
// verify or its key is not a registered provider, 404 no record, 409 stale,
// 413 over the size bound, 422 the record is refused by the format rules
// (wrong chain, expired, future, bad endpoint), 503 the registry cannot be read.

const (
	endpointRecordsPathBase = "/endpoint-records/"
	// MaxEndpointRecords bounds the store: one record per provider key.
	MaxEndpointRecords = 4096
)

var (
	ErrRecordStale     = errors.New("mailbox: the record is not newer than the one held")
	ErrTooManyRecords  = errors.New("mailbox: the endpoint record store is full")
	ErrProviderUnknown = errors.New("mailbox: the record's key is not a registered provider")
	ErrRegistryDown    = errors.New("mailbox: the provider registry cannot be read")
)

// ProviderRegistered reports whether key is a registered provider on chain.
// A read failure is an error, never a "no": the caller refuses the record.
type ProviderRegistered func(key [32]byte) (bool, error)

// EndpointRecordStore keeps the newest verified record per provider key.
type EndpointRecordStore struct {
	mu           sync.Mutex
	chainGenesis [32]byte
	registered   ProviderRegistered
	now          func() uint64
	records      map[[32]byte][]byte
	signedAt     map[[32]byte]uint64
}

// NewEndpointRecordStore returns an empty store for one chain. registered is
// required: with no registry the store refuses every record (fail closed).
func NewEndpointRecordStore(chainGenesis [32]byte, registered ProviderRegistered) *EndpointRecordStore {
	return &EndpointRecordStore{
		chainGenesis: chainGenesis,
		registered:   registered,
		now:          func() uint64 { return uint64(time.Now().Unix()) },
		records:      map[[32]byte][]byte{},
		signedAt:     map[[32]byte]uint64{},
	}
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
	if s.registered == nil {
		return zero, ErrRegistryDown
	}
	known, err := s.registered(rec.ProviderPublicKey)
	if err != nil {
		return zero, ErrRegistryDown
	}
	if !known {
		return zero, ErrProviderUnknown
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.signedAt[rec.ProviderPublicKey]; ok {
		// The same bytes again are a success: an Agent re-sends its current
		// record every few minutes, so a mailbox that lost its memory is
		// refilled within minutes, not at the next signing.
		if rec.SignedAt == held && bytes.Equal(s.records[rec.ProviderPublicKey], wire) {
			return rec.ProviderPublicKey, nil
		}
		if rec.SignedAt <= held {
			return zero, ErrRecordStale
		}
	} else if len(s.records) >= MaxEndpointRecords {
		return zero, ErrTooManyRecords
	}
	s.records[rec.ProviderPublicKey] = append([]byte(nil), wire...)
	s.signedAt[rec.ProviderPublicKey] = rec.SignedAt
	return rec.ProviderPublicKey, nil
}

// Get returns a copy of the newest record for key, if one is held.
func (s *EndpointRecordStore) Get(key [32]byte) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, ok := s.records[key]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), wire...), true
}

// ErrRecordTooLarge reports a body over the record bound.
var ErrRecordTooLarge = errors.New("mailbox: the endpoint record is larger than the bound")

// ErrKeyMismatch reports a record PUT under another provider's path.
var ErrKeyMismatch = errors.New("mailbox: the record's key does not match the path")

// EnableEndpointRecords turns the endpoint-record route on. Off by default.
func (s *Server) EnableEndpointRecords(chainGenesis [32]byte, registered ProviderRegistered) {
	s.endpoints = NewEndpointRecordStore(chainGenesis, registered)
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
			writeError(w, http.StatusNotFound, "no endpoint record for this provider")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(wire)
	case http.MethodPut:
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
	case errors.Is(err, ErrProviderUnknown), errors.Is(err, endpointrecord.ErrBadSignature), errors.Is(err, endpointrecord.ErrBadKey):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrRegistryDown):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	}
}
