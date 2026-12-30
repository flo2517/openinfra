package mailbox

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/storagerecord"
)

func storageRecord(t *testing.T, account, seed byte, signedAt uint64, address string) ([]byte, [32]byte, [32]byte) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(append([]byte{seed}, make([]byte, 31)...))
	record := storagerecord.Record{ChainGenesis: epGenesis, Account: [32]byte{account},
		PublicKey: [32]byte(key.Public().(ed25519.PublicKey)), SignedAt: signedAt, Address: address}
	wire, err := record.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	return wire, record.Account, record.PublicKey
}

// storageStore is a store whose clock the test moves, with the accounts it lists.
func storageStore(t *testing.T) (*StorageRecordStore, map[[32]byte]StorageProvider, func(time.Duration)) {
	t.Helper()
	s := NewStorageRecordStore(epGenesis)
	at := time.Unix(int64(epNow), 0)
	s.clock = func() time.Time { return at }
	s.now = func() uint64 { return uint64(at.Unix()) }
	listed := map[[32]byte]StorageProvider{}
	source := func() (StorageProviderList, error) {
		out := map[[32]byte]StorageProvider{}
		for account, provider := range listed {
			out[account] = provider
		}
		return StorageProviderList{Providers: out}, nil
	}
	return s, listed, func(by time.Duration) {
		t.Helper()
		at = at.Add(by)
		if err := s.RefreshProviders(source); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAStorageRecordIsOfItsAccountAndItsPresentKey(t *testing.T) {
	s, listed, pass := storageStore(t)
	wire, account, key := storageRecord(t, 1, 1, epNow, "203.0.113.7:50060")
	if err := s.Put(wire, nil); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("before any list: %v", err)
	}
	pass(0)
	if err := s.Put(wire, nil); !errors.Is(err, ErrProviderUnknown) {
		t.Fatalf("an unknown account: %v", err)
	}
	listed[account] = StorageProvider{Status: 0, Key: key}
	pass(0)
	if err := s.Put(wire, nil); !errors.Is(err, ErrProviderNotLive) {
		t.Fatalf("a registered one, not verified: %v", err)
	}
	listed[account] = StorageProvider{Status: ProviderStatusActive, Key: key}
	pass(0)
	if err := s.Put(wire, &[32]byte{2}); !errors.Is(err, ErrAccountMismatch) {
		t.Fatalf("another path: %v", err)
	}
	if err := s.Put(wire, &account); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(wire, &account); err != nil {
		t.Fatalf("the same bytes again: %v", err)
	}
	older, _, _ := storageRecord(t, 1, 1, epNow-1, "203.0.113.8:50060")
	if err := s.Put(older, &account); !errors.Is(err, ErrRecordStale) {
		t.Fatalf("an older record: %v", err)
	}
	if got, _ := s.Get(account); string(got) != string(wire) {
		t.Fatal("the held record changed")
	}

	// The key is rotated: the old key's record is neither served nor taken,
	// and the new key's replaces it even with an earlier date.
	rotated, _, newKey := storageRecord(t, 1, 9, epNow-5, "203.0.113.9:50060")
	listed[account] = StorageProvider{Status: ProviderStatusActive, Key: newKey}
	pass(0)
	if got, _ := s.Get(account); got != nil {
		t.Fatal("a record under a rotated key was served")
	}
	newer, _, _ := storageRecord(t, 1, 1, epNow+1, "203.0.113.7:50060")
	if err := s.Put(newer, &account); !errors.Is(err, ErrNotPresentKey) {
		t.Fatalf("the old key: %v", err)
	}
	if err := s.Put(rotated, &account); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(account); string(got) != string(rotated) {
		t.Fatal("the new key's record is not served")
	}
	pass(25 * time.Hour)
	if got, _ := s.Get(account); got != nil {
		t.Fatal("an expired record was served")
	}
}

func TestTheStorageListIsPagedAndSaysWhenItMayBeShort(t *testing.T) {
	s, listed, pass := storageStore(t)
	s.SetWarmup(6 * time.Minute)
	var wires [][]byte
	for i := byte(1); i <= 3; i++ {
		wire, account, key := storageRecord(t, i, i, epNow, fmt.Sprintf("203.0.113.%d:50060", i))
		listed[account] = StorageProvider{Status: ProviderStatusVerified, Key: key}
		wires = append(wires, wire)
	}
	if _, err := s.Page(nil, 10); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("before any list: %v", err)
	}
	pass(0)
	for _, wire := range wires {
		if err := s.Put(wire, nil); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.Page(nil, 2)
	if err != nil || first.Complete || len(first.Records) != 2 || first.Records[0] != hex.EncodeToString(wires[0]) {
		t.Fatalf("got %+v, %v", first, err)
	}
	if _, absent := s.Get([32]byte{9}); absent {
		t.Fatal("a missing record was a verdict during the warm-up")
	}
	for range 6 {
		pass(time.Minute)
	}
	next, ok := parseAccount(first.Next)
	if !ok {
		t.Fatalf("next %q", first.Next)
	}
	last, err := s.Page(&next, 2)
	if err != nil || !last.Complete || last.Next != "" || len(last.Records) != 1 || last.Records[0] != hex.EncodeToString(wires[2]) {
		t.Fatalf("got %+v, %v", last, err)
	}
	// A verdict is per account: one just listed, or just given a new key, has
	// none yet; one that is not listed has none at all.
	if _, absent := s.Get([32]byte{9}); absent {
		t.Fatal("an account that is not listed got a verdict")
	}
	listed[[32]byte{8}] = StorageProvider{Status: ProviderStatusActive, Key: [32]byte{8}}
	pass(time.Minute)
	if _, absent := s.Get([32]byte{8}); absent {
		t.Fatal("a provider listed a minute ago got a verdict")
	}
	for range 6 {
		pass(time.Minute)
	}
	if _, absent := s.Get([32]byte{8}); !absent {
		t.Fatal("a missing record is no verdict after the warm-up")
	}
	listed[[32]byte{8}] = StorageProvider{Status: ProviderStatusActive, Key: [32]byte{7}}
	pass(time.Minute)
	if _, absent := s.Get([32]byte{8}); absent {
		t.Fatal("a key just rotated to got a verdict")
	}
	// An outage makes the list unusable, and the one after it starts again.
	s.mu.Lock()
	s.providersAt = s.providersAt.Add(-time.Hour)
	s.mu.Unlock()
	if _, err := s.Page(nil, 2); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("a stale provider list: %v", err)
	}
	pass(0)
	if page, err := s.Page(nil, 10); err != nil || page.Complete || len(page.Records) != 3 {
		t.Fatalf("after an outage: %+v, %v", page, err)
	}
}

func TestStorageRecordRoutes(t *testing.T) {
	wire, account, key := storageRecord(t, 1, 1, uint64(time.Now().Unix()), "203.0.113.7:50060")
	call := func(handler http.Handler, method, path, body string) (int, string) {
		t.Helper()
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(method, path, strings.NewReader(body)))
		return recorder.Code, recorder.Body.String()
	}
	server := NewServer(NewStore(1), nil, &recordingLogger{})
	path := "/storage-records/" + hex.EncodeToString(account[:])
	for _, off := range []string{path, "/storage-records"} {
		if code, _ := call(server.Handler(), http.MethodGet, off, ""); code != http.StatusNotFound {
			t.Fatalf("%s with the routes off: %d", off, code)
		}
	}
	store := server.EnableStorageRecords(epGenesis)
	if err := store.RefreshProviders(func() (StorageProviderList, error) {
		return StorageProviderList{Providers: map[[32]byte]StorageProvider{account: {Status: ProviderStatusActive, Key: key}}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := server.Handler()
	if code, body := call(handler, http.MethodPut, path, string(wire)); code != http.StatusNoContent {
		t.Fatalf("PUT: %d %s", code, body)
	}
	if code, body := call(handler, http.MethodGet, path, ""); code != http.StatusOK || body != string(wire) {
		t.Fatalf("GET: %d", code)
	}
	code, body := call(handler, http.MethodGet, "/storage-records?limit=256", "")
	var page StorageRecordPage
	if err := json.Unmarshal([]byte(body), &page); err != nil || code != http.StatusOK || len(page.Records) != 1 || !page.Complete {
		t.Fatalf("list: %d %s %v", code, body, err)
	}
	for request, want := range map[[2]string]int{
		{http.MethodGet, "/storage-records?limit=0"}:                     http.StatusBadRequest,
		{http.MethodGet, "/storage-records?limit=257"}:                   http.StatusBadRequest,
		{http.MethodGet, "/storage-records?after=zz"}:                    http.StatusBadRequest,
		{http.MethodGet, "/storage-records/abc"}:                         http.StatusBadRequest,
		{http.MethodPost, "/storage-records"}:                            http.StatusMethodNotAllowed,
		{http.MethodDelete, path}:                                        http.StatusMethodNotAllowed,
		{http.MethodPut, "/storage-records/" + strings.Repeat("00", 32)}: http.StatusBadRequest,
	} {
		if code, _ := call(handler, request[0], request[1], string(wire)); code != want {
			t.Errorf("%v: %d, want %d", request, code, want)
		}
	}
	// Reads are limited per source too.
	for range maxStorageReadsPerSourcePerMinute {
		call(handler, http.MethodGet, path, "")
	}
	for _, read := range []string{path, "/storage-records"} {
		if code, _ := call(handler, http.MethodGet, read, ""); code != http.StatusTooManyRequests {
			t.Fatalf("%s past the budget: %d", read, code)
		}
	}
	// The budget is per source: 30 PUTs a minute.
	last := 0
	for range maxPutsPerSourcePerMinute + 1 {
		last, _ = call(handler, http.MethodPut, path, string(wire))
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("past the budget: %d", last)
	}
}

// the storage records' list never goes back to an older head, the same rule as the endpoint records' list.
func TestAStorageListFromAnOlderHeadIsRefused(t *testing.T) {
	s := NewStorageRecordStore(epGenesis)
	at := time.Unix(int64(epNow), 0)
	s.clock = func() time.Time { return at }
	var account, key [32]byte
	account[0], key[0] = 1, 2
	list := func(head uint64) StorageProviderSource {
		return func() (StorageProviderList, error) {
			return StorageProviderList{Head: head, Providers: map[[32]byte]StorageProvider{account: {Status: ProviderStatusActive, Key: key}}}, nil
		}
	}
	if err := s.RefreshProviders(list(5)); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshProviders(list(4)); !errors.Is(err, ErrListBehind) {
		t.Fatalf("a list at an older head must be refused, got %v", err)
	}
	if s.head != 5 {
		t.Fatalf("the list at head 5 must be kept, got head %d", s.head)
	}
	if err := s.RefreshProviders(list(5)); err != nil {
		t.Fatalf("a list at the same head is taken, got %v", err)
	}
}
