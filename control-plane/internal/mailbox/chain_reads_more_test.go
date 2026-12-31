package mailbox

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
)

// countingChain counts the reads of the finalized block, which the return GET makes from the cached head.
type countingChain struct {
	*meshChain
	finalizedReads int
}

func (c *countingChain) FinalizedBlock(ctx context.Context) (uint64, error) {
	c.finalizedReads++
	return c.meshChain.FinalizedBlock(ctx)
}

// Valid peer fetches are proven, so they give their budget back: every one of them is answered 200.
func TestValidPeerFetchesAreNeverChargedToTheBudget(t *testing.T) {
	m := newMesh(t)
	for i := range DefaultUnprovenPutsPerSourcePerMinute + 1 {
		status, _ := m.get(2, 2, m.chain.finalized)
		if status != http.StatusOK {
			t.Fatalf("valid fetch %d = %d, want 200", i+1, status)
		}
	}
}

// Old fetches that carry a correct signature are not proven (they are not recent), so they use the budget:
// past it, the source is answered 429 with no chain read.
func TestOldSignedPeerFetchesUseTheBudget(t *testing.T) {
	m := newMesh(t)
	m.chain.finalized = 1000
	old := m.chain.finalized - peerFetchWindowBlocks - 1
	for i := range DefaultUnprovenPutsPerSourcePerMinute {
		status, _ := m.get(2, 2, old)
		if status != http.StatusForbidden {
			t.Fatalf("old fetch %d = %d, want 403", i+1, status)
		}
	}
	read := m.chain.heads
	status, _ := m.get(2, 2, old)
	if status != http.StatusTooManyRequests {
		t.Fatalf("old fetch past the budget = %d, want 429", status)
	}
	if m.chain.heads != read {
		t.Fatal("the chain was read for an old fetch past the budget")
	}
}

// Two GETs of a held return read the finalized block at most once: the cached head sweeps the store, and the
// return GET makes no head read of its own.
func TestAHeldReturnTakesOneHeadReadForTwoGets(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	inner := returnChain(t, key, 500, LeaseStateActive)
	chain := &countingChain{meshChain: inner}
	s := NewServer(NewStore(8), NewCachingValidator(chain, time.Minute), slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.EnableSnapshotReturns(inner, inner.genesis, 8)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	if got := putReturn(t, srv.URL, 7, signedReturn(t, key, inner.genesis, 7, 1)); got != http.StatusOK {
		t.Fatalf("PUT = %d, want 200", got)
	}
	heads, reads := inner.heads, chain.finalizedReads
	for range 2 {
		resp, err := http.Get(srv.URL + "/snapshot-returns/7/1")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET of a held return = %d, want 200", resp.StatusCode)
		}
	}
	if inner.heads != heads {
		t.Fatal("a held return's GET fixed the head of the chain")
	}
	if n := chain.finalizedReads - reads; n > 1 {
		t.Fatalf("two GETs read the finalized block %d times, want at most 1", n)
	}
}

// A route validator whose lookup bound is spent refuses its head read, and the route answers 503 for it.
func TestARouteValidatorRefusesAHeadReadPastItsBound(t *testing.T) {
	validator, err := NewRouteValidator(nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	for validator.lookups.take(time.Now(), false) {
	}
	if _, err := validator.AtHead(context.Background()); !errors.Is(err, ErrTooManyLookups) {
		t.Fatalf("AtHead past the bound: %v, want ErrTooManyLookups", err)
	}

	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	chain := returnChain(t, key, 500, LeaseStateActive)
	s := NewServer(NewStore(8), chain, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.EnableSnapshotReturns(validator, chain.genesis, 8)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	if got := putReturn(t, srv.URL, 7, signedReturn(t, key, chain.genesis, 7, 1)); got != http.StatusServiceUnavailable {
		t.Fatalf("return PUT past the shared bound = %d, want 503", got)
	}
}
