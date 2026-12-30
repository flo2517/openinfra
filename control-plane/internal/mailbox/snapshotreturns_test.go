package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

const testReturnGenesis = 0x41

// fixedReturn builds the fixed fields of a record, as the Agent lays them out.
func fixedReturn(genesis [32]byte, lease, sequence uint64, bucket uint32, storage byte, blobID [32]byte, blobSize uint64, keyID [32]byte) []byte {
	f := make([]byte, snapshotReturnFixedLen)
	binary.LittleEndian.PutUint16(f[0:2], snapshotReturnFormatVersion)
	copy(f[2:34], genesis[:])
	binary.LittleEndian.PutUint64(f[34:42], lease)
	copy(f[42:74], bytes.Repeat([]byte{0x51}, 32))
	binary.LittleEndian.PutUint64(f[74:82], sequence)
	binary.LittleEndian.PutUint32(f[114:118], bucket)
	f[118] = storage
	copy(f[119:151], blobID[:])
	binary.LittleEndian.PutUint64(f[151:159], blobSize)
	copy(f[159:191], keyID[:])
	return f
}

// signedReturn builds an inline entry under key: the fixed fields, the composite signature over the
// digest, and a sealed tail of the bucket's size. The mailbox does not open the tail.
func signedReturn(t *testing.T, key *compositesig.PrivateKey, genesis [32]byte, lease, sequence uint64) []byte {
	t.Helper()
	keyID := compositesig.ShortID(key.PublicKey())
	fixed := fixedReturn(genesis, lease, sequence, 4096, snapshotReturnStorageInline, [32]byte{}, 0, keyID)
	digest := sha256.Sum256(append([]byte(snapshotReturnDomain), fixed...))
	sig, err := key.Sign(snapshotReturnContext, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sealed := bytes.Repeat([]byte{0x7}, snapshotReturnNonceLen+4096+snapshotReturnTagLen)
	out := append(append(append([]byte(nil), fixed...), sig...), sealed...)
	return out
}

// returnChain is a chain whose lease 7 is held by provider account 9, whose present key is key.
func returnChain(t *testing.T, key *compositesig.PrivateKey, end uint32, state byte) *meshChain {
	t.Helper()
	edPub := key.PublicKey()[:32]
	var account [32]byte
	account[0] = 9
	var present [32]byte
	copy(present[:], edPub)
	return &meshChain{
		genesis:   [32]byte{testReturnGenesis},
		finalized: 1000,
		leases: map[uint64]LeaseFacts{
			7: {State: state, Provider: account, End: end},
		},
		memberships: map[uint64]Membership{},
		present:     map[[32]byte][32]byte{account: present},
	}
}

func newReturnServer(t *testing.T, chain *meshChain, maxLeases int) string {
	t.Helper()
	s := NewServer(NewStore(8), chain, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.EnableSnapshotReturns(chain, chain.genesis, maxLeases)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv.URL
}

func putReturn(t *testing.T, base string, lease uint64, body []byte) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, base+"/snapshot-returns/"+strconv.FormatUint(lease, 10), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestAReturnFromTheLeasesPresentKeyIsHeldAndServed(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	chain := returnChain(t, key, 500, LeaseStateActive)
	base := newReturnServer(t, chain, 8)
	body := signedReturn(t, key, chain.genesis, 7, 1)
	if got := putReturn(t, base, 7, body); got != http.StatusOK {
		t.Fatalf("PUT = %d, want 200", got)
	}
	resp, err := http.Get(base + "/snapshot-returns/7/1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, body) {
		t.Fatalf("GET = %d, the held entry must come back unchanged", resp.StatusCode)
	}
}

func TestAReturnSignedByAnotherKeyIsRefused(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	other, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, LeaseStateActive)
	base := newReturnServer(t, chain, 8)
	if got := putReturn(t, base, 7, signedReturn(t, other, chain.genesis, 7, 1)); got != http.StatusForbidden {
		t.Fatalf("PUT = %d, want 403", got)
	}
}

func TestAReturnNamingAnotherChainOrLeaseIsRefused(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, LeaseStateActive)
	base := newReturnServer(t, chain, 8)
	if got := putReturn(t, base, 7, signedReturn(t, key, [32]byte{0x99}, 7, 1)); got != http.StatusForbidden {
		t.Fatalf("another chain: PUT = %d, want 403", got)
	}
	if got := putReturn(t, base, 8, signedReturn(t, key, chain.genesis, 7, 1)); got != http.StatusBadRequest {
		t.Fatalf("another lease in the path: PUT = %d, want 400", got)
	}
}

func TestAnEndedLeaseStillTakesItsRecordsWithinTheRetentionWindow(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	// The lease ended at block 500; the head is 1000, inside the seven days.
	chain := returnChain(t, key, 500, 2)
	base := newReturnServer(t, chain, 8)
	if got := putReturn(t, base, 7, signedReturn(t, key, chain.genesis, 7, 1)); got != http.StatusOK {
		t.Fatalf("an ended lease inside its window: PUT = %d, want 200", got)
	}
}

func TestAReturnPastTheRetentionWindowIsGone(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, LeaseStateActive)
	chain.finalized = 500 + SnapshotReturnRetentionBlocks
	base := newReturnServer(t, chain, 8)
	if got := putReturn(t, base, 7, signedReturn(t, key, chain.genesis, 7, 1)); got != http.StatusGone {
		t.Fatalf("PUT past the window = %d, want 410", got)
	}
}

func TestTheRouteIsOffByDefault(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, LeaseStateActive)
	s := NewServer(NewStore(8), chain, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	if got := putReturn(t, srv.URL, 7, signedReturn(t, key, chain.genesis, 7, 1)); got != http.StatusNotFound {
		t.Fatalf("PUT with the route off = %d, want 404", got)
	}
}

func TestOnlyTheThreeNewestRecordsAreKept(t *testing.T) {
	store := NewSnapshotReturnStore(8)
	for seq := uint64(1); seq <= 4; seq++ {
		if err := store.Put(7, seq, []byte{byte(seq)}, [32]byte{}, 500, 1000); err != nil {
			t.Fatalf("sequence %d: %v", seq, err)
		}
	}
	if _, ok := store.Get(7, 1); ok {
		t.Fatal("the oldest record must be dropped")
	}
	for seq := uint64(2); seq <= 4; seq++ {
		if _, ok := store.Get(7, seq); !ok {
			t.Fatalf("sequence %d must be kept", seq)
		}
	}
}

func TestASequenceNotAboveTheNewestIsRefused(t *testing.T) {
	store := NewSnapshotReturnStore(8)
	if err := store.Put(7, 5, []byte{1}, [32]byte{}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{0, 4} {
		if err := store.Put(7, seq, []byte{1}, [32]byte{}, 500, 1000); err != ErrReturnSequenceReused {
			t.Fatalf("sequence %d = %v, want ErrReturnSequenceReused", seq, err)
		}
	}
	// Different bytes at the held sequence are a conflict, not a resend.
	if err := store.Put(7, 5, []byte{2}, [32]byte{}, 500, 1000); err != ErrReturnSequenceReused {
		t.Fatalf("different bytes at sequence 5 = %v, want ErrReturnSequenceReused", err)
	}
}

func TestTheSameBytesSentAgainAreAnsweredAsStored(t *testing.T) {
	// A lost answer looks the same to the sender as a refusal, so the same record is answered
	// as stored. Nothing changes: the record is held once.
	store := NewSnapshotReturnStore(8)
	if err := store.Put(7, 5, []byte{1, 2}, [32]byte{}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(7, 5, []byte{1, 2}, [32]byte{}, 500, 1000); err != nil {
		t.Fatalf("the same bytes again = %v, want nil", err)
	}
	if got := store.Bytes(); got != 2 {
		t.Fatalf("held bytes = %d, want 2 (held once)", got)
	}
}

func TestTheSameReturnSentTwiceOverHTTPIsAnsweredTwice(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, 1)
	base := newReturnServer(t, chain, 8)
	body := signedReturn(t, key, chain.genesis, 7, 1)
	for i := 0; i < 2; i++ {
		if got := putReturn(t, base, 7, body); got != http.StatusOK {
			t.Fatalf("send %d of the same return: PUT = %d, want 200", i+1, got)
		}
	}
}

func TestAnExpiredLeaseIsSweptBeforeTheStoreIsCalledFull(t *testing.T) {
	store := NewSnapshotReturnStore(1)
	if err := store.Put(7, 1, []byte{1}, [32]byte{}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	// Lease 7's window has closed at this head, so its place is free for lease 8.
	if err := store.Put(8, 1, []byte{1}, [32]byte{}, 600000, 500+SnapshotReturnRetentionBlocks); err != nil {
		t.Fatalf("a new lease with a full store of expired leases = %v, want nil", err)
	}
}

func TestTheBackgroundSweepDropsExpiredReturnsAndTheyLeaveTheSharedBudget(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, 1)
	s := NewServer(NewStore(8), chain, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.EnableSnapshotReturns(chain, chain.genesis, 8)
	if err := s.returns.store.Put(7, 1, []byte{1, 2, 3}, [32]byte{}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	if got := s.heldBytes(); got != 3 {
		t.Fatalf("held bytes = %d, want the return's 3 counted in the shared budget", got)
	}
	chain.finalized = 500 + SnapshotReturnRetentionBlocks
	if dropped := s.sweepSnapshotReturns(context.Background(), chain); dropped != 1 {
		t.Fatalf("sweep dropped %d leases, want 1", dropped)
	}
	if got := s.heldBytes(); got != 0 {
		t.Fatalf("held bytes after the sweep = %d, want 0", got)
	}
}

func TestOneProviderHoldsOnlyItsShareOfTheLeases(t *testing.T) {
	store := NewSnapshotReturnStore(64)
	store.maxPerProvider = 2
	a := [32]byte{0xaa}
	b := [32]byte{0xbb}
	for _, lease := range []uint64{1, 2} {
		if err := store.Put(lease, 1, []byte{1}, a, 500, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Put(3, 1, []byte{1}, a, 500, 1000); err != ErrReturnProviderLeases {
		t.Fatalf("a third lease for the same provider = %v, want ErrReturnProviderLeases", err)
	}
	if err := store.Put(4, 1, []byte{1}, b, 500, 1000); err != nil {
		t.Fatalf("another provider's lease = %v, want nil", err)
	}
}

func TestALeaseThatHasNotStartedIsRefused(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, LeaseStateCreated)
	base := newReturnServer(t, chain, 8)
	if got := putReturn(t, base, 7, signedReturn(t, key, chain.genesis, 7, 1)); got != http.StatusConflict {
		t.Fatalf("a lease still Created: PUT = %d, want 409", got)
	}
}

func TestTheRetentionWindowDropsALeasesRecords(t *testing.T) {
	store := NewSnapshotReturnStore(8)
	if err := store.Put(7, 1, []byte{1}, [32]byte{}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	store.SweepAt(500 + SnapshotReturnRetentionBlocks)
	if _, ok := store.Get(7, 1); ok {
		t.Fatal("the window closed, so the record must be gone")
	}
	if err := store.Put(7, 2, []byte{1}, [32]byte{}, 500, 500+SnapshotReturnRetentionBlocks); err != ErrReturnExpired {
		t.Fatalf("a later record = %v, want ErrReturnExpired", err)
	}
}

func TestTheStoreHoldsOnlyTheConfiguredNumberOfLeases(t *testing.T) {
	store := NewSnapshotReturnStore(1)
	if err := store.Put(7, 1, []byte{1}, [32]byte{}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(8, 1, []byte{1}, [32]byte{}, 500, 1000); err != ErrReturnStoreFull {
		t.Fatalf("a second lease = %v, want ErrReturnStoreFull", err)
	}
}

func TestAMalformedRecordIsRefusedBeforeItsSignature(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	good := signedReturn(t, key, [32]byte{testReturnGenesis}, 7, 1)
	cases := map[string][]byte{}
	v2 := append([]byte(nil), good...)
	binary.LittleEndian.PutUint16(v2[0:2], 2)
	cases["another version"] = v2
	odd := append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(odd[114:118], 8192)
	cases["a bucket that is not listed"] = odd
	tag := append([]byte(nil), good...)
	tag[118] = 2
	cases["an unknown storage tag"] = tag
	blob := append([]byte(nil), good...)
	blob[119] = 1
	cases["blob fields on an inline record"] = blob
	cases["a short sealed tail"] = good[:len(good)-1]
	for name, body := range cases {
		if _, err := decodeSnapshotReturn(body); err != ErrReturnMalformed {
			t.Errorf("%s: %v, want ErrReturnMalformed", name, err)
		}
	}
	if _, err := decodeSnapshotReturn(good); err != nil {
		t.Fatalf("the good record decodes: %v", err)
	}
}

// recordUnder builds an inline record at sequence 5 for lease 7, signed under key, with a sealed
// tail of one repeated byte. Only the provider key id and the signature depend on key.
func recordUnder(t *testing.T, key *compositesig.PrivateKey, sequence uint64, tail byte) []byte {
	t.Helper()
	keyID := compositesig.ShortID(key.PublicKey())
	fixed := fixedReturn([32]byte{testReturnGenesis}, 7, sequence, 4096, snapshotReturnStorageInline, [32]byte{}, 0, keyID)
	digest := sha256.Sum256(append([]byte(snapshotReturnDomain), fixed...))
	sig, err := key.Sign(snapshotReturnContext, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sealed := bytes.Repeat([]byte{tail}, snapshotReturnNonceLen+4096+snapshotReturnTagLen)
	return append(append(append([]byte(nil), fixed...), sig...), sealed...)
}

// A record signed again under the present key replaces the one held at its sequence, after a key
// rotation. The lease keeps its highest sequence and the held bytes are counted once.
func TestARecordSignedAgainUnderThePresentKeyReplacesTheHeldOne(t *testing.T) {
	oldKey, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	held := recordUnder(t, oldKey, 5, 0x7)
	again := recordUnder(t, newKey, 5, 0x7)
	provider := [32]byte{9}
	store := NewSnapshotReturnStore(8)
	if err := store.Put(7, 5, held, provider, 500, 1000); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(7, 5, again, provider, 500, 1000); err != nil {
		t.Fatalf("the record under the present key = %v, want nil", err)
	}
	if got, ok := store.Get(7, 5); !ok || !bytes.Equal(got, again) {
		t.Fatal("the held record was not replaced")
	}
	if got := store.Bytes(); got != len(again) {
		t.Fatalf("held bytes = %d, want %d (counted once)", got, len(again))
	}
	if err := store.Put(7, 4, again, provider, 500, 1000); err != ErrReturnSequenceReused {
		t.Fatalf("a sequence below the highest = %v, want ErrReturnSequenceReused", err)
	}
}

// A record at a held sequence that changes any signed field, or the sealed tail, is still refused.
func TestAReplacementThatChangesASignedFieldIsRefused(t *testing.T) {
	oldKey, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	held := recordUnder(t, oldKey, 5, 0x7)
	provider := [32]byte{9}
	cases := map[string][]byte{
		"the sealed tail": recordUnder(t, newKey, 5, 0x8),
	}
	changedHash := recordUnder(t, newKey, 5, 0x7)
	changedHash[82] ^= 1 // the sealed hash, a signed field
	cases["the sealed hash"] = changedHash
	for name, raw := range cases {
		store := NewSnapshotReturnStore(8)
		if err := store.Put(7, 5, held, provider, 500, 1000); err != nil {
			t.Fatal(err)
		}
		if err := store.Put(7, 5, raw, provider, 500, 1000); err != ErrReturnSequenceReused {
			t.Fatalf("a replacement that changes %s = %v, want ErrReturnSequenceReused", name, err)
		}
	}
}

// A record under the same key as the held one is never a replacement, even when only its signature bytes
// differ. The mailbox checks only the Ed25519 half, so a flipped byte in the ML-DSA half passes the signature
// check; it must still be refused, and the held record must stay as it was.
func TestAChangedSignatureUnderTheSameKeyIsRefusedAndTheHeldRecordStays(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	chain := returnChain(t, key, 500, LeaseStateActive)
	base := newReturnServer(t, chain, 8)
	good := signedReturn(t, key, chain.genesis, 7, 1)
	if got := putReturn(t, base, 7, good); got != http.StatusOK {
		t.Fatalf("PUT = %d, want 200", got)
	}
	bad := append([]byte(nil), good...)
	bad[snapshotReturnFixedLen+100] ^= 1
	if got := putReturn(t, base, 7, bad); got != http.StatusConflict {
		t.Fatalf("a changed signature under the same key = %d, want 409", got)
	}
	resp, err := http.Get(base + "/snapshot-returns/7/1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(got, good) {
		t.Fatal("the held record was replaced by a record under the same key")
	}
}

func TestTheDefaultLeasesPerProviderIsTwoHundredFiftySix(t *testing.T) {
	if got := NewSnapshotReturnStore(1024).maxPerProvider; got != 256 {
		t.Fatalf("the default leases per provider = %d, want 256", got)
	}
}

func TestTheLeasesPerProviderIsAnOperatorSettingWithinTheLeaseBound(t *testing.T) {
	key, _ := compositesig.GenerateKey(compositesig.Composite65)
	chain := returnChain(t, key, 500, 1)
	s := NewServer(NewStore(8), chain, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := s.ConfigureSnapshotReturnLeasesPerProvider(4); err == nil {
		t.Fatal("configuring the leases per provider with the route off must fail")
	}
	s.EnableSnapshotReturns(chain, chain.genesis, 8)
	// A quarter of the 8-lease bound is 2: 0 and 3 are refused, 2 is accepted.
	for _, bad := range []int{0, 3} {
		if err := s.ConfigureSnapshotReturnLeasesPerProvider(bad); err == nil {
			t.Fatalf("leases per provider %d must be refused", bad)
		}
	}
	if err := s.ConfigureSnapshotReturnLeasesPerProvider(2); err != nil {
		t.Fatal(err)
	}
	if got := s.returns.store.maxPerProvider; got != 2 {
		t.Fatalf("leases per provider = %d, want 2", got)
	}
}

func TestOneProviderAtItsLimitLeavesRoomForAnother(t *testing.T) {
	store := NewSnapshotReturnStore(8)
	store.maxPerProvider = 2
	greedy := [32]byte{0x01}
	other := [32]byte{0x02}
	for _, lease := range []uint64{1, 2} {
		if err := store.Put(lease, 1, []byte{1}, greedy, 500, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Put(3, 1, []byte{1}, greedy, 500, 1000); err != ErrReturnProviderLeases {
		t.Fatalf("a provider past its limit = %v, want ErrReturnProviderLeases", err)
	}
	// Another provider still gets places: the total is not full.
	for _, lease := range []uint64{4, 5} {
		if err := store.Put(lease, 1, []byte{1}, other, 500, 1000); err != nil {
			t.Fatalf("another provider's lease %d = %v, want nil", lease, err)
		}
	}
}

func TestTheRouteTotalDefaultsToFourThousandNinetySix(t *testing.T) {
	if DefaultMaxSnapshotReturnLeases != 4096 {
		t.Fatalf("the default route total = %d, want 4096", DefaultMaxSnapshotReturnLeases)
	}
	if got := DefaultMaxSnapshotReturnLeases / 4; got < DefaultSnapshotReturnLeasesPerProvider {
		t.Fatalf("a quarter of the total = %d, below the default per-provider %d", got, DefaultSnapshotReturnLeasesPerProvider)
	}
}

func TestTheByteSharesAndTotalAreTheDefaults(t *testing.T) {
	if DefaultSnapshotReturnBytesPerProvider != 16<<20 || DefaultSnapshotReturnBytesTotal != 128<<20 {
		t.Fatalf("byte limits = %d per provider and %d in all, want 16 MiB and 128 MiB",
			DefaultSnapshotReturnBytesPerProvider, DefaultSnapshotReturnBytesTotal)
	}
	store := NewSnapshotReturnStore(8)
	if store.maxBytesPerProvider != DefaultSnapshotReturnBytesPerProvider || store.maxBytesTotal != DefaultSnapshotReturnBytesTotal {
		t.Fatal("a new store must take the default byte limits")
	}
}

func TestOneProviderIsHeldToItsByteShare(t *testing.T) {
	store := NewSnapshotReturnStore(8)
	store.maxBytesPerProvider = 10
	greedy := [32]byte{0x01}
	other := [32]byte{0x02}
	if err := store.Put(1, 1, make([]byte, 6), greedy, 500, 1000); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(2, 1, make([]byte, 6), greedy, 500, 1000); err != ErrReturnProviderBytes {
		t.Fatalf("a provider past its byte share = %v, want ErrReturnProviderBytes", err)
	}
	if err := store.Put(3, 1, make([]byte, 6), other, 500, 1000); err != nil {
		t.Fatalf("another provider within its share = %v, want nil", err)
	}
}

func TestTheRouteTotalBytesAreBounded(t *testing.T) {
	store := NewSnapshotReturnStore(8)
	store.maxBytesTotal = 10
	if err := store.Put(1, 1, make([]byte, 6), [32]byte{0x01}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(2, 1, make([]byte, 6), [32]byte{0x02}, 500, 1000); err != ErrReturnStoreBytes {
		t.Fatalf("the route past its byte total = %v, want ErrReturnStoreBytes", err)
	}
}

func TestARecordRefusedForBytesTakesNoPlace(t *testing.T) {
	// The refused first record must not leave an empty lease holding one of the few places.
	store := NewSnapshotReturnStore(1)
	store.maxBytesTotal = 4
	if err := store.Put(7, 1, make([]byte, 5), [32]byte{0x01}, 500, 1000); err != ErrReturnStoreBytes {
		t.Fatalf("an oversize first record = %v, want ErrReturnStoreBytes", err)
	}
	if err := store.Put(8, 1, make([]byte, 2), [32]byte{0x02}, 500, 1000); err != nil {
		t.Fatalf("the place after a refused record = %v, want nil", err)
	}
}
