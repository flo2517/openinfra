package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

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

func registry(known ...[32]byte) ProviderRegistered {
	return func(key [32]byte) (bool, error) {
		for _, k := range known {
			if k == key {
				return true, nil
			}
		}
		return false, nil
	}
}

func storeAt(reg ProviderRegistered) *EndpointRecordStore {
	s := NewEndpointRecordStore(epGenesis, reg)
	s.now = func() uint64 { return epNow }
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
	s := storeAt(func([32]byte) (bool, error) { return false, errors.New("chain down") })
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
	srv.endpoints.registered = registry(key, [32]byte{0xff})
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
