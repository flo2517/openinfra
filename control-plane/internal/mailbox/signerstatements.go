package mailbox

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/openinfra/network/internal/signerstatement"
)

// ADR-052 amendment 2, stage 2: the provider's signer statement, kept beside the endpoint records.
//
//	PUT /signer-statements/{provider_public_key_hex}   body: the signed statement
//	GET /signer-statements/{provider_public_key_hex}   body: the newest unexpired statement
//
// It follows the endpoint record route: one statement per provider account, admitted only for the
// key the provider list has in force, refused before storage unless its signature verifies under that key, and
// it shares the endpoint route's per-source PUT budget. A newer issued replaces the held one; an older
// or equal one is refused (409), except that the identical bytes again are accepted (204). An expired
// statement is never served, so a reader sees "does not enforce" instead of a stale yes.
const (
	signerStatementsPathBase = "/signer-statements/"
	// MaxSignerStatements bounds the store: one statement per provider account.
	MaxSignerStatements = 4096
)

var (
	ErrSignerStale     = errors.New("mailbox: the statement is not newer than the one held")
	ErrSignerFull      = errors.New("mailbox: the signer statement store is full")
	ErrSignerNotServed = errors.New("mailbox: no unexpired signer statement for this provider")
	ErrSignerTooLarge  = errors.New("mailbox: the signer statement is larger than the bound")
)

type heldStatement struct {
	signer  [32]byte
	wire    []byte
	issued  uint64
	expires uint64
}

// SignerStatementStore keeps the newest signer statement per provider account.
type SignerStatementStore struct {
	mu        sync.Mutex
	genesis   [32]byte
	endpoints *EndpointRecordStore
	now       func() uint64
	held      map[[32]byte]heldStatement
}

// NewSignerStatementStore returns an empty store for one chain, admitting keys through endpoints.
func NewSignerStatementStore(chainGenesis [32]byte, endpoints *EndpointRecordStore, now func() uint64) *SignerStatementStore {
	return &SignerStatementStore{
		genesis:   chainGenesis,
		endpoints: endpoints,
		now:       now,
		held:      map[[32]byte]heldStatement{},
	}
}

// Put verifies wire under key and keeps it if it is the newest for the key.
func (s *SignerStatementStore) Put(wire []byte, key [32]byte) error {
	if len(wire) > signerstatement.MaxBytes {
		return ErrSignerTooLarge
	}
	account, err := s.endpoints.AdmitKey(key)
	if err != nil {
		return err
	}
	now := s.now()
	st, err := signerstatement.Verify(key[:], s.genesis, account, now, wire)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.held[account]
	if ok && held.signer == key {
		if held.issued == st.Issued && bytes.Equal(held.wire, wire) {
			return nil
		}
		if st.Issued <= held.issued {
			return ErrSignerStale
		}
	}
	if !ok && len(s.held) >= MaxSignerStatements {
		// A full store first gives up its expired statements, as the endpoint store does.
		for other, old := range s.held {
			if now >= old.expires {
				delete(s.held, other)
			}
		}
		if len(s.held) >= MaxSignerStatements {
			return ErrSignerFull
		}
	}
	s.held[account] = heldStatement{signer: key, wire: append([]byte(nil), wire...), issued: st.Issued, expires: st.Expires}
	return nil
}

// Get returns a copy of the newest unexpired statement held for key. The key must still be in force.
func (s *SignerStatementStore) Get(key [32]byte) ([]byte, error) {
	if !s.endpoints.ListUsable() {
		return nil, ErrRegistryDown
	}
	account, err := s.endpoints.AdmitKey(key)
	if err != nil {
		return nil, ErrSignerNotServed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.held[account]
	if !ok || held.signer != key || s.now() >= held.expires {
		return nil, ErrSignerNotServed
	}
	return append([]byte(nil), held.wire...), nil
}

// EnableSignerStatements turns the signer statement route on. It needs the endpoint route, whose key
// list and budget it uses. Off by default.
func (s *Server) EnableSignerStatements(chainGenesis [32]byte) *SignerStatementStore {
	if s.endpoints == nil {
		return nil
	}
	s.signerStatements = NewSignerStatementStore(chainGenesis, s.endpoints, func() uint64 { return uint64(s.endpoints.clock().Unix()) })
	return s.signerStatements
}

func (s *Server) signerStatementsHandler(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, signerStatementsPathBase)
	keyBytes, err := hex.DecodeString(rest)
	if err != nil || len(keyBytes) != 32 {
		writeError(w, http.StatusBadRequest, "the path is /signer-statements/{32-byte public key, hex}")
		return
	}
	var key [32]byte
	copy(key[:], keyBytes)
	switch r.Method {
	case http.MethodGet:
		wire, err := s.signerStatements.Get(key)
		if err != nil {
			writeSignerError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(wire)
	case http.MethodPut:
		if !s.endpoints.allowPut(sourceOf(r)) {
			writeEndpointError(w, ErrTooManyPuts)
			return
		}
		wire, err := io.ReadAll(io.LimitReader(r.Body, int64(signerstatement.MaxBytes)+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "the body could not be read")
			return
		}
		if err := s.signerStatements.Put(wire, key); err != nil {
			writeSignerError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "signer statements support GET and PUT only")
	}
}

// writeSignerError maps a refusal to a status. A refused statement never reads as an enforcing provider:
// every GET failure is a 404 or 503, and a PUT refusal is a 4xx that says why.
func writeSignerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrRegistryDown):
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, ErrSignerNotServed):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrSignerTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, ErrSignerStale):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrSignerFull):
		writeError(w, http.StatusInsufficientStorage, err.Error())
	case errors.Is(err, ErrTooManyPuts):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, signerstatement.ErrSig), errors.Is(err, signerstatement.ErrKey), errors.Is(err, ErrProviderUnknown), errors.Is(err, ErrProviderNotLive):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, signerstatement.ErrBinding), errors.Is(err, signerstatement.ErrVersion),
		errors.Is(err, signerstatement.ErrLifetime), errors.Is(err, signerstatement.ErrExpired),
		errors.Is(err, signerstatement.ErrLength):
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}
