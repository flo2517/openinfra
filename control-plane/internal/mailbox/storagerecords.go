package mailbox

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/storagerecord"
)

// ADR-068 Amendment 3: storage node records, by which a tenant finds a node it
// was not told about. The record is provider-signed and verified here before it
// is kept; a tenant verifies it again, against finalized state, when it reads it.
//
//	PUT /storage-records/{provider_account_hex}   body: the wire record
//	GET /storage-records/{provider_account_hex}   body: the newest record
//	GET /storage-records?after={account_hex}&limit=N
//
// One record per provider account, signed with the account's present key: a
// record signed with a key that was rotated away is neither taken nor served.
// Admission is as for endpoint records: a list of Verified and Active providers
// read once per ProviderListInterval, 30 PUTs per minute per source, records in
// memory and expired after a day.
//
// A source gets 120 reads a minute. A missing record is a 404 only once the
// account could have been taken, under its present key, for the warm-up.
//
// A list answers pages of at most MaxStoragePage records in account order, with
// `next` while there are more, so that it is never cut short silently, and with
// `complete` false while this mailbox has not been able to take records for the
// whole warm-up (after a start or an outage) or is full.

const (
	storageRecordsPath     = "/storage-records"
	storageRecordsPathBase = "/storage-records/"
	// MaxStorageRecords bounds the store: one record per provider account.
	MaxStorageRecords = 4096
	// MaxStoragePage bounds one page of the list.
	MaxStoragePage = 256
	// maxStorageReadsPerSourcePerMinute is the per-source GET budget.
	maxStorageReadsPerSourcePerMinute = 120
)

var (
	ErrNotPresentKey   = errors.New("mailbox: the record is not signed with the provider's present key")
	ErrAccountMismatch = errors.New("mailbox: the record's account does not match the path")
)

// StorageProvider is what admission needs of one registered provider.
type StorageProvider struct {
	Status uint8
	// Key is the key the account signs with now.
	Key [32]byte
}

// StorageProviderList is the provider list read at one finalized head: the store keeps it only while the head does
// not go back.
type StorageProviderList struct {
	Head      uint64
	Providers map[[32]byte]StorageProvider
}

// StorageProviderSource reads every registered provider's finalized status and present key, by account, at one head.
type StorageProviderSource func() (StorageProviderList, error)

type storageEntry struct {
	wire     []byte
	key      [32]byte
	signedAt uint64
}

// StorageRecordStore keeps the newest verified record per provider account.
type StorageRecordStore struct {
	mu           sync.Mutex
	chainGenesis [32]byte
	now          func() uint64
	clock        func() time.Time
	records      map[[32]byte]storageEntry
	providers    map[[32]byte]StorageProvider
	providersAt  time.Time
	// head is the finalized head the held list was read at.
	head uint64
	// usableSince is when the list last became usable after not being so.
	usableSince time.Time
	// keySince is, per account, since when a usable list has had it live under
	// the key it has now.
	keySince map[[32]byte]time.Time
	warmup   time.Duration
	puts     *sourceLimiter
	reads    *sourceLimiter
}

// NewStorageRecordStore returns an empty store for one chain. It refuses every
// record until RefreshProviders has read the provider list once.
func NewStorageRecordStore(chainGenesis [32]byte) *StorageRecordStore {
	return &StorageRecordStore{
		chainGenesis: chainGenesis,
		now:          func() uint64 { return uint64(time.Now().Unix()) },
		clock:        time.Now,
		records:      map[[32]byte]storageEntry{},
		providers:    map[[32]byte]StorageProvider{},
		keySince:     map[[32]byte]time.Time{},
		puts:         newSourceLimiter(maxPutsPerSourcePerMinute),
		reads:        newSourceLimiter(maxStorageReadsPerSourcePerMinute),
	}
}

// SetWarmup sets how long the store must have been able to take records before
// a list is complete and a missing record answers 404 rather than 503.
func (s *StorageRecordStore) SetWarmup(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.warmup = d
}

func (s *StorageRecordStore) listUsableLocked() bool {
	return !s.providersAt.IsZero() && s.clock().Sub(s.providersAt) <= maxProviderListAge
}

// completeLocked reports that a provider which publishes here would be held.
func (s *StorageRecordStore) completeLocked() bool {
	if !s.listUsableLocked() || (s.warmup > 0 && s.clock().Sub(s.usableSince) < s.warmup) {
		return false
	}
	if len(s.records) >= MaxStorageRecords {
		s.evictLocked()
	}
	return len(s.records) < MaxStorageRecords
}

// RefreshProviders replaces the provider list with what src reads. On failure
// the last list is kept; its age decides whether it still admits records.
func (s *StorageRecordStore) RefreshProviders(src StorageProviderSource) error {
	if src == nil {
		return ErrRegistryDown
	}
	list, err := src()
	if err != nil {
		return err
	}
	providers := list.Providers
	s.mu.Lock()
	defer s.mu.Unlock()
	if list.Head < s.head {
		return ErrListBehind
	}
	now, usable := s.clock(), s.listUsableLocked()
	if !usable {
		s.usableSince = now
	}
	keySince := make(map[[32]byte]time.Time, len(providers))
	for account, provider := range providers {
		if !statusLive(provider.Status) {
			continue
		}
		keySince[account] = now
		if before := s.providers[account]; usable && statusLive(before.Status) && before.Key == provider.Key {
			keySince[account] = s.keySince[account]
		}
	}
	s.providers, s.providersAt, s.keySince, s.head = providers, now, keySince, list.Head
	return nil
}

// RunProviderRefresh reads the list at once and then every ProviderListInterval
// until stop is closed, logging the first failure of an outage and its end.
func (s *StorageRecordStore) RunProviderRefresh(stop <-chan struct{}, src StorageProviderSource) {
	failing, seen := false, false
	refresh := func() {
		if err := s.RefreshProviders(src); err != nil {
			if !failing {
				slog.Warn("storage records: provider list read failed; keeping the last list", "error", err)
			}
			failing = true
			return
		}
		if failing || !seen {
			slog.Info("storage records: provider list read ok")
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

// presentLocked reports whether key is the present key of a live account.
func (s *StorageRecordStore) presentLocked(account, key [32]byte) bool {
	provider, ok := s.providers[account]
	return ok && statusLive(provider.Status) && provider.Key == key
}

// evictLocked removes records that will never be served again.
func (s *StorageRecordStore) evictLocked() {
	now := s.now()
	for account, held := range s.records {
		if expired(held.signedAt, now) || !s.presentLocked(account, held.key) {
			delete(s.records, account)
		}
	}
}

// Put verifies wire and keeps it if it is the newest for its account. want,
// when set, is the account the record must be of.
func (s *StorageRecordStore) Put(wire []byte, want *[32]byte) error {
	record, err := storagerecord.Verify(wire, s.chainGenesis, s.now())
	if err != nil {
		return err
	}
	if want != nil && *want != record.Account {
		return ErrAccountMismatch
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.listUsableLocked() {
		return ErrRegistryDown
	}
	provider, found := s.providers[record.Account]
	switch {
	case !found:
		return ErrProviderUnknown
	case !statusLive(provider.Status):
		return ErrProviderNotLive
	case provider.Key != record.PublicKey:
		return ErrNotPresentKey
	}
	held, ok := s.records[record.Account]
	switch {
	// A record under a key rotated away orders nothing.
	case ok && held.key == record.PublicKey:
		if record.SignedAt == held.signedAt && bytes.Equal(held.wire, wire) {
			return nil
		}
		if record.SignedAt <= held.signedAt {
			return ErrRecordStale
		}
	case !ok && len(s.records) >= MaxStorageRecords:
		s.evictLocked()
		if len(s.records) >= MaxStorageRecords {
			return ErrTooManyRecords
		}
	}
	s.records[record.Account] = storageEntry{bytes.Clone(wire), record.PublicKey, record.SignedAt}
	return nil
}

// servableLocked reports whether the held record of account may be given out.
func (s *StorageRecordStore) servableLocked(account [32]byte, held storageEntry, now uint64) bool {
	return !expired(held.signedAt, now) && s.presentLocked(account, held.key)
}

// Get returns the record of account. With none, absent says whether that means
// the provider published none here.
func (s *StorageRecordStore) Get(account [32]byte) (wire []byte, absent bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.records[account]; ok && s.servableLocked(account, held, s.now()) {
		return bytes.Clone(held.wire), false
	}
	since, live := s.keySince[account]
	return nil, s.completeLocked() && (s.warmup <= 0 || (live && s.clock().Sub(since) >= s.warmup))
}

// StorageRecordPage is one page of the list.
type StorageRecordPage struct {
	// Records are wire records, hex, in account order.
	Records []string `json:"records"`
	// Next is the account to ask after for the following page; empty on the last.
	Next     string `json:"next"`
	Complete bool   `json:"complete"`
}

// Page returns up to limit records of the accounts after after, or
// ErrRegistryDown while the provider list cannot be trusted.
func (s *StorageRecordStore) Page(after *[32]byte, limit int) (StorageRecordPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	page := StorageRecordPage{Records: []string{}}
	if !s.listUsableLocked() {
		return page, ErrRegistryDown
	}
	now := s.now()
	accounts := make([][32]byte, 0, len(s.records))
	for account, held := range s.records {
		if (after == nil || bytes.Compare(account[:], after[:]) > 0) && s.servableLocked(account, held, now) {
			accounts = append(accounts, account)
		}
	}
	slices.SortFunc(accounts, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	if len(accounts) > limit {
		accounts = accounts[:limit]
		page.Next = hex.EncodeToString(accounts[limit-1][:])
	}
	for _, account := range accounts {
		page.Records = append(page.Records, hex.EncodeToString(s.records[account].wire))
	}
	page.Complete = s.completeLocked()
	return page, nil
}

// EnableStorageRecords turns the storage record routes on. Off by default. The
// caller also runs RunProviderRefresh on the returned store.
func (s *Server) EnableStorageRecords(chainGenesis [32]byte) *StorageRecordStore {
	s.storage = NewStorageRecordStore(chainGenesis)
	return s.storage
}

func parseAccount(text string) ([32]byte, bool) {
	var account [32]byte
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != len(account) {
		return account, false
	}
	copy(account[:], raw)
	return account, true
}

func (s *Server) storageListHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "the list of storage records supports GET only")
		return
	}
	if !s.storage.reads.allow(sourceOf(r), s.storage.clock()) {
		writeError(w, http.StatusTooManyRequests, "too many reads from this source")
		return
	}
	var after *[32]byte
	if text := r.URL.Query().Get("after"); text != "" {
		account, ok := parseAccount(text)
		if !ok {
			writeError(w, http.StatusBadRequest, "after is a 32-byte account, hex")
			return
		}
		after = &account
	}
	limit := MaxStoragePage
	if text := r.URL.Query().Get("limit"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > MaxStoragePage {
			writeError(w, http.StatusBadRequest, "limit is 1 to 256")
			return
		}
		limit = n
	}
	page, err := s.storage.Page(after, limit)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func (s *Server) storageRecordHandler(w http.ResponseWriter, r *http.Request) {
	account, ok := parseAccount(strings.TrimPrefix(r.URL.Path, storageRecordsPathBase))
	if !ok {
		writeError(w, http.StatusBadRequest, "the path is /storage-records/{32-byte account, hex}")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if !s.storage.reads.allow(sourceOf(r), s.storage.clock()) {
			writeError(w, http.StatusTooManyRequests, "too many reads from this source")
			return
		}
		wire, absent := s.storage.Get(account)
		switch {
		case wire != nil:
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(wire)
		case absent:
			writeError(w, http.StatusNotFound, "no storage record for this provider")
		default:
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusServiceUnavailable, "the storage record store has not been able to take records for long enough; no verdict yet")
		}
	case http.MethodPut:
		if !s.storage.puts.allow(sourceOf(r), s.storage.clock()) {
			writeError(w, http.StatusTooManyRequests, "too many record PUTs from this source")
			return
		}
		wire, err := io.ReadAll(io.LimitReader(r.Body, storagerecord.MaxRecordBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "the body could not be read")
			return
		}
		if err := s.storage.Put(wire, &account); err != nil {
			writeStorageError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "storage records support GET and PUT only")
	}
}

func writeStorageError(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	switch {
	case errors.Is(err, ErrAccountMismatch):
		status = http.StatusBadRequest
	case errors.Is(err, storagerecord.ErrTooLarge):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrRecordStale):
		status = http.StatusConflict
	case errors.Is(err, ErrTooManyRecords):
		status = http.StatusInsufficientStorage
	case errors.Is(err, ErrProviderUnknown), errors.Is(err, ErrProviderNotLive),
		errors.Is(err, ErrNotPresentKey), errors.Is(err, storagerecord.ErrBadSignature):
		status = http.StatusForbidden
	case errors.Is(err, ErrRegistryDown):
		status = http.StatusServiceUnavailable
	}
	writeError(w, status, err.Error())
}
