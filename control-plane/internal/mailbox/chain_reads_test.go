package mailbox

import (
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// A return PUT for another chain is refused before any chain read (the genesis is a constant of the route).
func TestAReturnForAnotherChainIsRefusedBeforeAnyRead(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	chain := returnChain(t, key, 500, LeaseStateActive)
	base := newReturnServer(t, chain, 8)
	other := [32]byte{9}
	read := chain.heads
	if got := putReturn(t, base, 7, signedReturn(t, key, other, 7, 1)); got != http.StatusForbidden {
		t.Fatalf("PUT for another chain = %d, want 403", got)
	}
	if chain.heads != read {
		t.Fatal("the chain was read for a return that names another chain")
	}
}

// A return GET for a lease the mailbox does not hold is answered 404 without a chain read.
func TestAReturnNotHeldIsAnsweredWithoutAChainRead(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	chain := returnChain(t, key, 500, LeaseStateActive)
	base := newReturnServer(t, chain, 8)
	read := chain.heads
	resp, err := http.Get(base + "/snapshot-returns/9/1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET of a lease not held = %d, want 404", resp.StatusCode)
	}
	if chain.heads != read {
		t.Fatal("the chain was read for a lease the mailbox does not hold")
	}
}

// A peer fetch that is not signed takes from the unproven budget of its source, like every other PUT: past
// the budget it is answered 429 and the chain is not read.
func TestPeerFetchesWithoutASignatureUseTheUnprovenBudget(t *testing.T) {
	m := newMesh(t)
	header := http.Header{}
	header.Set(BlockHeader, strconv.FormatUint(6, 10))
	header.Set(ProviderSignatureHeader, hex.EncodeToString(make([]byte, 64)))
	for range DefaultUnprovenPutsPerSourcePerMinute {
		status, _ := m.send(http.MethodGet, peerRecordsPathBase+"2", nil, header)
		m.expect("unsigned fetch", status, http.StatusForbidden)
	}
	read := m.chain.heads
	status, _ := m.send(http.MethodGet, peerRecordsPathBase+"2", nil, header)
	m.expect("past the budget", status, http.StatusTooManyRequests)
	if m.chain.heads != read {
		t.Fatal("the chain was read for a source past its unproven budget")
	}
}

// A highest-sequence record that broke on a failed write is rewritten from memory on the next order, so the
// next higher order is taken without a restart, and the file then holds the right highest after a reopen.
func TestABrokenHighestRecordIsRewrittenBeforeTheNextOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "highest")
	store, err := NewDurableSnapshotOrderStore(4, path)
	if err != nil {
		t.Fatal(err)
	}
	var consumer, signer [32]byte
	consumer[0], signer[0] = 1, 1
	if _, err := store.PutFor(7, consumer, signer, 1, []byte("first"), 100); err != nil {
		t.Fatalf("first order: %v", err)
	}
	store.highest.broken = true // a failed write, as record would leave it
	if _, err := store.PutFor(7, consumer, signer, 2, []byte("second"), 100); err != nil {
		t.Fatalf("the next order must be taken once the record is rewritten: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The rewrite holds the highest as it was, then the new order is appended: the last line is the highest.
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := "7 " + hex.EncodeToString(consumer[:]) + " 2"
	if last := lines[len(lines)-1]; last != want {
		t.Fatalf("the record's last line is %q after the rewrite, want %q", last, want)
	}
}
