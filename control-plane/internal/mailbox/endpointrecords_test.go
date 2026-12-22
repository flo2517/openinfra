package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfra/network/internal/endpointrecord"
)

var epGenesis = [32]byte{0x47}

const epNow uint64 = 1_800_000_000

// epRecord builds a wire record for the key derived from seed, signed at signedAt.
func epRecord(t *testing.T, seed byte, signedAt uint64, endpoint string) ([]byte, [32]byte) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(append([]byte{seed}, make([]byte, 31)...))
	pub := key.Public().(ed25519.PublicKey)
	var body []byte
	body = append(body, 0, 0, 0, 1)
	body = append(body, epGenesis[:]...)
	body = append(body, pub...)
	body = append(body, u64(signedAt)...)
	body = append(body, 0, 0, 0, byte(len(endpoint)))
	body = append(body, endpoint...)
	body = append(body, u64(1000)...)
	body = append(body, u64(500)...)
	body = append(body, make([]byte, 32)...)
	msg := append([]byte(endpointrecord.RecordDomain), body...)
	wire := append(body, ed25519.Sign(key, msg)...)
	var k [32]byte
	copy(k[:], pub)
	return wire, k
}

func u64(v uint64) []byte {
	b := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b
}

// registry reports every listed key as an Active provider, and every other key
// as unregistered.
func registry(known ...[32]byte) ProviderLookup {
	return func(key [32]byte) (uint8, bool, error) {
		for _, k := range known {
			if k == key {
				return ProviderStatusActive, true, nil
			}
		}
		return 0, false, nil
	}
}

func storeAt(lookup ProviderLookup) *EndpointRecordStore {
	s := NewEndpointRecordStore(epGenesis, lookup)
	s.now = func() uint64 { return epNow }
	s.clock = func() time.Time { return time.Unix(int64(epNow), 0) }
	return s
}

func TestTheNewestRecordWinsAndAnOlderOneIsRefused(t *testing.T) {
	wire1, key := epRecord(t, 1, epNow-100, "a.example:7443")
	wire2, _ := epRecord(t, 1, epNow-10, "b.example:7443")
	s := storeAt(registry(key))
	if _, err := s.Put(wire1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(wire2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(wire1, nil); !errors.Is(err, ErrRecordStale) {
		t.Fatalf("an older record must be refused, got %v", err)
	}
	got, ok := s.Get(key)
	if !ok || !bytes.Equal(got, wire2) {
		t.Fatal("the newest record must be the one held")
	}
}

func TestAnUnregisteredKeyIsRefused(t *testing.T) {
	wire, _ := epRecord(t, 2, epNow-5, "a:1")
	s := storeAt(registry())
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrProviderUnknown) {
		t.Fatalf("want ErrProviderUnknown, got %v", err)
	}
}

func TestARegistryErrorRefusesTheRecord(t *testing.T) {
	wire, _ := epRecord(t, 3, epNow-5, "a:1")
	s := storeAt(func([32]byte) (uint8, bool, error) { return 0, false, errors.New("chain down") })
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("want ErrRegistryDown, got %v", err)
	}
}

func TestWithNoRegistryEveryRecordIsRefused(t *testing.T) {
	wire, _ := epRecord(t, 4, epNow-5, "a:1")
	s := storeAt(nil)
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("with no registry the store must refuse, got %v", err)
	}
}

func TestAWrongChainRecordIsRefusedBeforeTheRegistry(t *testing.T) {
	wire, key := epRecord(t, 5, epNow-5, "a:1")
	s := NewEndpointRecordStore([32]byte{0x99}, registry(key))
	s.now = func() uint64 { return epNow }
	if _, err := s.Put(wire, nil); !errors.Is(err, endpointrecord.ErrWrongChain) {
		t.Fatalf("want ErrWrongChain, got %v", err)
	}
}

func TestPutThenGetOverHTTP(t *testing.T) {
	wire, key := epRecord(t, 6, epNow-5, "203.0.113.9:7443")
	srv := &Server{}
	srv.endpoints = storeAt(registry(key))
	h := srv.Handler()
	path := endpointRecordsPathBase + hex.EncodeToString(key[:])

	put := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(wire))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, put)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT: want 204, got %d: %s", rec.Code, rec.Body.String())
	}

	get := httptest.NewRequest(http.MethodGet, path, nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, get)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), wire) {
		t.Fatalf("GET: want the stored record, got %d", rec.Code)
	}
}

func TestTheHTTPPathMustMatchTheRecordsKey(t *testing.T) {
	wire, key := epRecord(t, 7, epNow-5, "a:1")
	srv := &Server{}
	srv.endpoints = storeAt(registry(key))
	other := make([]byte, 32)
	other[0] = 0xff
	path := endpointRecordsPathBase + hex.EncodeToString(other)
	// The record verifies and is registered, but it is filed under another
	// key: refused as a mismatch, and nothing is stored under either key.
	srv.endpoints.lookup = registry(key, [32]byte{0xff})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPut, path, bytes.NewReader(wire)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a record under another key's path must be 400, got %d", rec.Code)
	}
	if _, held := srv.endpoints.Get(key); held {
		t.Fatal("a mismatched PUT must not store the record under its own key")
	}
}

func TestAMalformedPathIsRefused(t *testing.T) {
	srv := &Server{}
	srv.endpoints = storeAt(registry())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, endpointRecordsPathBase+"nothex", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", rec.Code)
	}
}

func TestTheIdenticalRecordAgainIsAcceptedAndADifferentOneAtTheSameTimeIsNot(t *testing.T) {
	wire, key := epRecord(t, 8, epNow-5, "a:1")
	other, _ := epRecord(t, 8, epNow-5, "b:1")
	s := storeAt(registry(key))
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatalf("the identical record again must be accepted, got %v", err)
	}
	if _, err := s.Put(other, nil); !errors.Is(err, ErrRecordStale) {
		t.Fatalf("a different record at the same signed_at must be refused, got %v", err)
	}
}

// A mailbox that restarts loses its memory. The Agent's next re-send of its
// current bytes refills it, with no new signature.
func TestAMailboxThatLostItsMemoryIsRefilledByTheAgentsResend(t *testing.T) {
	wire, key := epRecord(t, 9, epNow-5, "203.0.113.5:7443")
	before := storeAt(registry(key))
	if _, err := before.Put(wire, nil); err != nil {
		t.Fatal(err)
	}
	after := storeAt(registry(key)) // the restart: an empty store
	if _, ok := after.Get(key); ok {
		t.Fatal("a restarted store starts empty")
	}
	if _, err := after.Put(wire, nil); err != nil {
		t.Fatalf("the Agent's resend must refill the store, got %v", err)
	}
	if got, ok := after.Get(key); !ok || !bytes.Equal(got, wire) {
		t.Fatal("the store must hold the resent record")
	}
}

// KS2: a registered provider that is not Verified or Active is refused.
func TestAProviderThatIsNotVerifiedOrActiveIsRefused(t *testing.T) {
	wire, key := epRecord(t, 10, epNow-5, "a:1")
	registered := func([32]byte) (uint8, bool, error) { return 0, true, nil } // Registered
	s := storeAt(registered)
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrProviderNotLive) {
		t.Fatalf("a Registered provider must be refused, got %v", err)
	}
	s.lookup = func([32]byte) (uint8, bool, error) { return 3, true, nil } // Suspended
	s.statuses = map[[32]byte]statusEntry{}
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrProviderNotLive) {
		t.Fatalf("a Suspended provider must be refused, got %v", err)
	}
	s.lookup = func([32]byte) (uint8, bool, error) { return ProviderStatusVerified, true, nil }
	s.statuses = map[[32]byte]statusEntry{}
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatalf("a Verified provider must be accepted, got %v", err)
	}
	_ = key
}

// KS2: the status is cached, so repeated PUTs for one key cost one read.
func TestTheProviderStatusIsReadOncePerCacheWindow(t *testing.T) {
	wire, key := epRecord(t, 11, epNow-5, "a:1")
	reads := 0
	s := storeAt(func(k [32]byte) (uint8, bool, error) {
		reads++
		return ProviderStatusActive, k == key, nil
	})
	for i := 0; i < 3; i++ {
		if _, err := s.Put(wire, nil); err != nil && !errors.Is(err, ErrRecordStale) {
			t.Fatal(err)
		}
	}
	if reads != 1 {
		t.Fatalf("want one registry read for three PUTs, got %d", reads)
	}
}

// KS2: an unregistered key is cached as missing, for a shorter window.
func TestAnUnknownKeyIsReadAgainOnlyAfterItsShortCacheWindow(t *testing.T) {
	wire, _ := epRecord(t, 12, epNow-5, "a:1")
	reads := 0
	now := time.Unix(int64(epNow), 0)
	s := storeAt(func([32]byte) (uint8, bool, error) { reads++; return 0, false, nil })
	s.clock = func() time.Time { return now }
	_, _ = s.Put(wire, nil)
	now = now.Add(5 * time.Second)
	_, _ = s.Put(wire, nil)
	if reads != 1 {
		t.Fatalf("within 10 s the miss must come from the cache, got %d reads", reads)
	}
	now = now.Add(10 * time.Second)
	_, _ = s.Put(wire, nil)
	if reads != 2 {
		t.Fatalf("after 10 s the key must be read again, got %d reads", reads)
	}
}

// KS1: a full store gives up its expired records before it refuses a new one.
func TestAFullStoreEvictsExpiredRecordsBeforeRefusing(t *testing.T) {
	wire, key := epRecord(t, 13, epNow-5, "a:1")
	s := storeAt(registry(key))
	for i := 0; i < MaxEndpointRecords; i++ {
		var k [32]byte
		k[0], k[1] = byte(i), byte(i>>8)
		k[2] = 0xee
		s.records[k] = []byte{1}
		s.signedAt[k] = epNow - 90000 // past the one-day lifetime
	}
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatalf("expired records must make room, got %v", err)
	}
	if len(s.records) != 1 {
		t.Fatalf("the expired records must be removed, %d left", len(s.records))
	}
}

// KS1: a full store of live records still refuses a new key.
func TestAFullStoreOfLiveRecordsStillRefuses(t *testing.T) {
	wire, key := epRecord(t, 14, epNow-5, "a:1")
	s := storeAt(registry(key))
	for i := 0; i < MaxEndpointRecords; i++ {
		var k [32]byte
		k[0], k[1] = byte(i), byte(i>>8)
		k[2] = 0xdd
		s.records[k] = []byte{1}
		s.signedAt[k] = epNow - 5
	}
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrTooManyRecords) {
		t.Fatalf("want ErrTooManyRecords, got %v", err)
	}
}

// Each source has a PUT budget per minute, then is refused until it recovers.
func TestOneSourceCannotExceedItsPutBudget(t *testing.T) {
	s := storeAt(registry())
	for i := 0; i < maxPutsPerSourcePerMinute; i++ {
		if !s.allowPut("198.51.100.1") {
			t.Fatalf("PUT %d within budget was refused", i+1)
		}
	}
	if s.allowPut("198.51.100.1") {
		t.Fatal("the PUT past the budget must be refused")
	}
	if !s.allowPut("198.51.100.2") {
		t.Fatal("another source must not share the budget")
	}
}
