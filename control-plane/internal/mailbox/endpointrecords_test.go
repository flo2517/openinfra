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

// listOf is a provider source that reports each listed key as Active, an account of its own, at counter 0.
func listOf(known ...[32]byte) ProviderSource {
	return func() (ProviderList, error) {
		m := map[[32]byte]ProviderEntry{}
		for _, k := range known {
			m[k] = ProviderEntry{Present: k, Status: ProviderStatusActive}
		}
		return ProviderList{Entries: m}, nil
	}
}

// storeAt returns a store at epNow whose list has been read once from src.
// A nil src leaves the list unread, so the store refuses everything.
func storeAt(src ProviderSource) *EndpointRecordStore {
	s := NewEndpointRecordStore(epGenesis)
	s.now = func() uint64 { return epNow }
	s.clock = func() time.Time { return time.Unix(int64(epNow), 0) }
	if src != nil {
		_ = s.RefreshProviders(src)
	}
	return s
}

func TestTheNewestRecordWinsAndAnOlderOneIsRefused(t *testing.T) {
	wire1, key := epRecord(t, 1, epNow-100, "a.example:7443")
	wire2, _ := epRecord(t, 1, epNow-10, "b.example:7443")
	s := storeAt(listOf(key))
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
	s := storeAt(listOf())
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrProviderUnknown) {
		t.Fatalf("want ErrProviderUnknown, got %v", err)
	}
}

// A store whose list was never read refuses every record (fail closed).
func TestBeforeTheFirstReadEveryRecordIsRefused(t *testing.T) {
	wire, _ := epRecord(t, 4, epNow-5, "a:1")
	s := storeAt(nil)
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("with no list the store must refuse, got %v", err)
	}
}

func TestAFailingFirstReadLeavesTheStoreRefusing(t *testing.T) {
	wire, key := epRecord(t, 3, epNow-5, "a:1")
	s := NewEndpointRecordStore(epGenesis)
	s.now = func() uint64 { return epNow }
	s.clock = func() time.Time { return time.Unix(int64(epNow), 0) }
	failing := func() (ProviderList, error) { return ProviderList{}, errors.New("chain down") }
	if err := s.RefreshProviders(failing); err == nil {
		t.Fatal("a failed read must be reported")
	}
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("want ErrRegistryDown, got %v", err)
	}
	_ = key
}

func TestAWrongChainRecordIsRefusedBeforeTheList(t *testing.T) {
	wire, key := epRecord(t, 5, epNow-5, "a:1")
	s := NewEndpointRecordStore([32]byte{0x99})
	s.now = func() uint64 { return epNow }
	s.clock = func() time.Time { return time.Unix(int64(epNow), 0) }
	_ = s.RefreshProviders(listOf(key))
	if _, err := s.Put(wire, nil); !errors.Is(err, endpointrecord.ErrWrongChain) {
		t.Fatalf("want ErrWrongChain, got %v", err)
	}
}

func TestPutThenGetOverHTTP(t *testing.T) {
	wire, key := epRecord(t, 6, epNow-5, "203.0.113.9:7443")
	srv := &Server{}
	srv.endpoints = storeAt(listOf(key))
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
	other := make([]byte, 32)
	other[0] = 0xff
	srv.endpoints = storeAt(listOf(key, [32]byte{0xff}))
	path := endpointRecordsPathBase + hex.EncodeToString(other)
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
	srv.endpoints = storeAt(listOf())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, endpointRecordsPathBase+"nothex", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", rec.Code)
	}
}

func TestTheIdenticalRecordAgainIsAcceptedAndADifferentOneAtTheSameTimeIsNot(t *testing.T) {
	wire, key := epRecord(t, 8, epNow-5, "a:1")
	other, _ := epRecord(t, 8, epNow-5, "b:1")
	s := storeAt(listOf(key))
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
	before := storeAt(listOf(key))
	if _, err := before.Put(wire, nil); err != nil {
		t.Fatal(err)
	}
	after := storeAt(listOf(key)) // the restart: an empty store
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

// KS2: only Verified and Active admit; Registered and Suspended are refused.
func TestOnlyVerifiedAndActiveProvidersAreAdmitted(t *testing.T) {
	wire, key := epRecord(t, 10, epNow-5, "a:1")
	s := NewEndpointRecordStore(epGenesis)
	s.now = func() uint64 { return epNow }
	s.clock = func() time.Time { return time.Unix(int64(epNow), 0) }
	for status, wantErr := range map[uint8]error{0: ErrProviderNotLive, 3: ErrProviderNotLive, 4: ErrProviderNotLive, 1: nil, 2: nil} {
		st := status
		_ = s.RefreshProviders(func() (ProviderList, error) {
			return ProviderList{Entries: map[[32]byte]ProviderEntry{key: {Present: key, Status: st}}}, nil
		})
		_, err := s.Put(wire, nil)
		if wantErr == nil && err != nil {
			t.Fatalf("status %d must be admitted, got %v", st, err)
		}
		if wantErr != nil && !errors.Is(err, wantErr) {
			t.Fatalf("status %d must be refused, got %v", st, err)
		}
	}
}

// KS4: admission reads the list, not the chain: many PUTs cost one read.
func TestAdmissionReadsNoChainPerRequest(t *testing.T) {
	var keys [][32]byte
	var wires [][]byte
	for seed := byte(20); seed < 25; seed++ {
		w, k := epRecord(t, seed, epNow-5, "a:1")
		wires = append(wires, w)
		keys = append(keys, k)
	}
	reads := 0
	src := func() (ProviderList, error) {
		reads++
		m := map[[32]byte]ProviderEntry{}
		for _, k := range keys {
			m[k] = ProviderEntry{Present: k, Status: ProviderStatusActive}
		}
		return ProviderList{Entries: m}, nil
	}
	s := storeAt(src)
	for _, w := range wires {
		if _, err := s.Put(w, nil); err != nil {
			t.Fatal(err)
		}
	}
	if reads != 1 {
		t.Fatalf("five PUTs must cost one list read, got %d", reads)
	}
}

// KS4: a kept list admits for at most five minutes, then refuses until a read.
func TestAKeptListExpiresAfterFiveMinutes(t *testing.T) {
	wire, key := epRecord(t, 30, epNow-5, "a:1")
	now := time.Unix(int64(epNow), 0)
	s := NewEndpointRecordStore(epGenesis)
	s.now = func() uint64 { return epNow }
	s.clock = func() time.Time { return now }
	_ = s.RefreshProviders(listOf(key))
	failing := func() (ProviderList, error) { return ProviderList{}, errors.New("chain down") }
	_ = s.RefreshProviders(failing) // keeps the last list
	now = now.Add(4 * time.Minute)
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatalf("a list kept under five minutes must admit, got %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("a list older than five minutes must refuse, got %v", err)
	}
}

// KS4: a provider that joins is admitted at the next list read.
func TestAProviderThatJoinsIsAdmittedAtTheNextRead(t *testing.T) {
	wire, key := epRecord(t, 31, epNow-5, "a:1")
	s := storeAt(listOf())
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrProviderUnknown) {
		t.Fatalf("before the list shows it, the key is unknown, got %v", err)
	}
	_ = s.RefreshProviders(listOf(key))
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatalf("after the next read the provider must be admitted, got %v", err)
	}
}

// KS1: a full store gives up its expired records before it refuses a new one.
func TestAFullStoreEvictsExpiredRecordsBeforeRefusing(t *testing.T) {
	wire, key := epRecord(t, 13, epNow-5, "a:1")
	s := storeAt(listOf(key))
	for i := 0; i < MaxEndpointRecords; i++ {
		var k [32]byte
		k[0], k[1] = byte(i), byte(i>>8)
		k[2] = 0xee
		s.held[k] = heldRecord{wire: []byte{1}, signedAt: epNow - 90000, signer: k}
	}
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatalf("expired records must make room, got %v", err)
	}
	if len(s.held) != 1 {
		t.Fatalf("the expired records must be removed, %d left", len(s.held))
	}
}

// KS1: a full store of live records still refuses a new key.
func TestAFullStoreOfLiveRecordsStillRefuses(t *testing.T) {
	wire, key := epRecord(t, 14, epNow-5, "a:1")
	s := storeAt(listOf(key))
	for i := 0; i < MaxEndpointRecords; i++ {
		var k [32]byte
		k[0], k[1] = byte(i), byte(i>>8)
		k[2] = 0xdd
		s.held[k] = heldRecord{wire: []byte{1}, signedAt: epNow - 5, signer: k}
	}
	if _, err := s.Put(wire, nil); !errors.Is(err, ErrTooManyRecords) {
		t.Fatalf("want ErrTooManyRecords, got %v", err)
	}
}

// Each source has a PUT budget per minute, then is refused until it recovers.
func TestOneSourceCannotExceedItsPutBudget(t *testing.T) {
	s := storeAt(listOf())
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

// KS2: IPv6 sources are counted per /64, so one host cannot multiply its budget
// by changing the low bits of its address.
func TestIPv6SourcesShareTheBudgetOfTheirSlash64(t *testing.T) {
	a := httptest.NewRequest(http.MethodPut, "/", nil)
	a.RemoteAddr = "[2001:db8:1:2::1]:4000"
	b := httptest.NewRequest(http.MethodPut, "/", nil)
	b.RemoteAddr = "[2001:db8:1:2:ffff::9]:4001"
	c := httptest.NewRequest(http.MethodPut, "/", nil)
	c.RemoteAddr = "[2001:db8:1:3::1]:4002"
	if sourceOf(a) != sourceOf(b) {
		t.Fatal("two addresses in one /64 must share a budget")
	}
	if sourceOf(a) == sourceOf(c) {
		t.Fatal("addresses in different /64s must not share a budget")
	}
}

// RR10a, RR10c: an unknown provider answers 404 only once the store could accept its
// record for the whole warm-up. The window starts at the first good provider-list
// read, not at the process start, and starts again after the list went stale.
func TestAnUnknownProviderIs404OnlyAfterAWholeWindowOfAcceptingRecords(t *testing.T) {
	_, key := epRecord(t, 7, epNow-5, "203.0.113.10:7443")
	store := NewEndpointRecordStore(epGenesis)
	clock := time.Unix(int64(epNow), 0)
	store.clock = func() time.Time { return clock }
	store.SetWarmup(6 * time.Minute)
	h := (&Server{endpoints: store}).Handler()
	path := endpointRecordsPathBase + hex.EncodeToString(key[:])
	want := func(when string, code int) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != code {
			t.Fatalf("%s: want %d, got %d", when, code, rec.Code)
		}
	}
	refresh := func(after time.Duration, src ProviderSource) {
		clock = clock.Add(after)
		_ = store.RefreshProviders(src)
	}
	down := func() (ProviderList, error) { return ProviderList{}, errors.New("chain down") }
	up := listOf(key)

	refresh(0, down)
	refresh(10*time.Minute, down)
	want("ten minutes after a start with no list read", http.StatusServiceUnavailable)

	refresh(0, up)
	for range 5 {
		refresh(time.Minute, up)
	}
	want("five minutes after the first good read", http.StatusServiceUnavailable)
	refresh(time.Minute, up)
	want("six minutes after the first good read", http.StatusNotFound)

	refresh(5*time.Minute, down)
	want("a failed read while the held list still admits records", http.StatusNotFound)
	refresh(time.Second, down)
	want("once the list is stale", http.StatusServiceUnavailable)

	refresh(time.Hour, up)
	want("at the first good read after the outage", http.StatusServiceUnavailable)
	for range 6 {
		refresh(time.Minute, up)
	}
	want("six minutes after the outage", http.StatusNotFound)
}

// RR15: the window is per key. On a store that has run for long, a provider that has
// just joined, or a key just rotated to, was refused until this list, so its missing
// record is no verdict yet. RR16: neither is one that a full store has no room for.
func TestAMissingRecordCountsOnlyForAKeyTheStoreCouldTakeForTheWholeWindow(t *testing.T) {
	_, old := epRecord(t, 7, epNow-5, "203.0.113.10:7443")
	_, fresh := epRecord(t, 8, epNow-5, "203.0.113.11:7443")
	store := NewEndpointRecordStore(epGenesis)
	clock := time.Unix(int64(epNow), 0)
	store.clock = func() time.Time { return clock }
	store.SetWarmup(6 * time.Minute)
	pass := func(minutes int, keys ...[32]byte) {
		t.Helper()
		for range minutes {
			clock = clock.Add(time.Minute)
			if err := store.RefreshProviders(listOf(keys...)); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := func(when string, key [32]byte, counts bool) {
		t.Helper()
		if got := store.AbsenceCounts(key); got != counts {
			t.Fatalf("%s: AbsenceCounts = %v, want %v", when, got, counts)
		}
	}

	pass(60, old)
	want("a provider listed for an hour", old, true)
	want("a key the list does not have", fresh, false)
	pass(1, old, fresh)
	want("a provider that has just joined", fresh, false)
	want("another provider's window is not restarted", old, true)
	pass(5, fresh)
	want("five minutes after it joined", fresh, false)
	want("the key a provider rotated away from", old, false)
	pass(1, fresh)
	want("six minutes after it joined", fresh, true)
	pass(1, old, fresh)
	want("a key that left the list and came back", old, false)

	for i := range MaxEndpointRecords {
		key := [32]byte{0xee, byte(i), byte(i >> 8)}
		store.held[key] = heldRecord{wire: []byte{1}, signedAt: epNow, signer: key}
	}
	want("a full store", fresh, false)
	store.now = func() uint64 { return epNow + 3*86400 }
	want("a full store of expired records", fresh, true)
}

// A record is filed by account and kept only while its key is the account's key in force. After the account
// rotates, the replaced key's record is refused, even dated later; the new key's record is accepted and served.
func TestARotatedAccountServesOnlyTheKeyInForce(t *testing.T) {
	account := [32]byte{0xaa}
	oldWire, oldKey := epRecord(t, 21, epNow-100, "a:1")
	newWire, newKey := epRecord(t, 22, epNow-200, "b:2")
	list := func(present [32]byte, counter uint64) ProviderSource {
		return func() (ProviderList, error) {
			return ProviderList{Entries: map[[32]byte]ProviderEntry{account: {Present: present, Rotations: counter, Status: ProviderStatusActive}}}, nil
		}
	}
	s := storeAt(list(oldKey, 0))
	if _, err := s.Put(oldWire, nil); err != nil {
		t.Fatalf("the key in force is admitted, got %v", err)
	}
	if err := s.RefreshProviders(list(newKey, 1)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get(oldKey); ok {
		t.Fatal("a record whose key is no longer in force must not be served")
	}
	// The holder of the replaced key signs one more record, dated a minute ahead of the held one.
	late, _ := epRecord(t, 21, epNow+60, "a:2")
	if _, err := s.Put(late, nil); !errors.Is(err, ErrProviderUnknown) {
		t.Fatalf("a record from the replaced key must be refused whatever its signed_at, got %v", err)
	}
	// The new key's record is older in signed_at, and is still the one held: its counter is the greater.
	if _, err := s.Put(newWire, nil); err != nil {
		t.Fatalf("the new key's record is admitted, got %v", err)
	}
	if got, ok := s.Get(newKey); !ok || !bytes.Equal(got, newWire) {
		t.Fatal("the new key's record must be served under its key in force")
	}
	if _, ok := s.Get(oldKey); ok {
		t.Fatal("the replaced key must not be served")
	}
}

// A list read at a lower head than the one held is refused, and the held list keeps serving.
func TestAListFromAnOlderHeadIsRefused(t *testing.T) {
	account := [32]byte{0xbb}
	wire, key := epRecord(t, 41, epNow-100, "a:1")
	at := func(head uint64, present [32]byte) ProviderSource {
		return func() (ProviderList, error) {
			return ProviderList{Head: head, Entries: map[[32]byte]ProviderEntry{account: {Present: present, Status: ProviderStatusActive}}}, nil
		}
	}
	s := storeAt(at(5, key))
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatal(err)
	}
	other := [32]byte{0xcc}
	if err := s.RefreshProviders(at(4, other)); !errors.Is(err, ErrListBehind) {
		t.Fatalf("a list from an older head must be refused, got %v", err)
	}
	if _, ok := s.Get(key); !ok {
		t.Fatal("the held list must keep serving after a refused refresh")
	}
}

// A list in which an account's counter goes down is refused, and the held list keeps serving.
func TestACounterThatGoesDownIsRefused(t *testing.T) {
	account := [32]byte{0xbb}
	wire, key := epRecord(t, 42, epNow-100, "a:1")
	at := func(head uint64, counter uint64) ProviderSource {
		return func() (ProviderList, error) {
			return ProviderList{Head: head, Entries: map[[32]byte]ProviderEntry{account: {Present: key, Rotations: counter, Status: ProviderStatusActive}}}, nil
		}
	}
	s := storeAt(at(1, 1))
	if _, err := s.Put(wire, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshProviders(at(2, 0)); !errors.Is(err, ErrListBehind) {
		t.Fatalf("a counter that goes down must be refused, got %v", err)
	}
	if _, ok := s.Get(key); !ok {
		t.Fatal("the held list must keep serving after a refused refresh")
	}
}
