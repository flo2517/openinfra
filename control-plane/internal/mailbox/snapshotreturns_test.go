package mailbox

import (
	"bytes"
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
		if err := store.Put(7, seq, []byte{byte(seq)}, 500, 1000); err != nil {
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
	if err := store.Put(7, 5, []byte{1}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{0, 4, 5} {
		if err := store.Put(7, seq, []byte{1}, 500, 1000); err != ErrReturnSequenceReused {
			t.Fatalf("sequence %d = %v, want ErrReturnSequenceReused", seq, err)
		}
	}
}

func TestTheRetentionWindowDropsALeasesRecords(t *testing.T) {
	store := NewSnapshotReturnStore(8)
	if err := store.Put(7, 1, []byte{1}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	store.SweepAt(500 + SnapshotReturnRetentionBlocks)
	if _, ok := store.Get(7, 1); ok {
		t.Fatal("the window closed, so the record must be gone")
	}
	if err := store.Put(7, 2, []byte{1}, 500, 500+SnapshotReturnRetentionBlocks); err != ErrReturnExpired {
		t.Fatalf("a later record = %v, want ErrReturnExpired", err)
	}
}

func TestTheStoreHoldsOnlyTheConfiguredNumberOfLeases(t *testing.T) {
	store := NewSnapshotReturnStore(1)
	if err := store.Put(7, 1, []byte{1}, 500, 1000); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(8, 1, []byte{1}, 500, 1000); err != ErrReturnStoreFull {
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
