package gateway

import (
	"net/http"
	"testing"
	"time"
)

// DN66: one declared key has its own budget of chain reads a minute, and a minute later it has
// the budget again.
func TestOneKeyHasItsOwnChainReadBudget(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	now := time.Unix(1_800_000_000, 0)
	in.cfg.Now = func() time.Time { return now }
	key := []byte("key-one")
	for i := 0; i < maxChainReadsPerKeyMinute; i++ {
		if code := in.takeChainRead(key); code != 0 {
			t.Fatalf("read %d refused: %d", i+1, code)
		}
	}
	if code := in.takeChainRead(key); code != http.StatusTooManyRequests {
		t.Fatalf("read past the key's budget answered %d", code)
	}
	if code := in.takeChainRead([]byte("key-two")); code != 0 {
		t.Fatalf("another key was refused: %d", code)
	}
	now = now.Add(time.Minute)
	if code := in.takeChainRead(key); code != 0 {
		t.Fatalf("the key has no budget a minute later: %d", code)
	}
}

// DN66: all keys together share one total, so many keys with their own budgets cannot make reads
// without end. A new key is refused once the total is spent.
func TestAllKeysShareOneChainReadTotal(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	now := time.Unix(1_800_000_000, 0)
	in.cfg.Now = func() time.Time { return now }
	spent := 0
	for k := 0; spent < maxChainReadsPerMinute; k++ {
		key := []byte{byte(k), byte(k >> 8), 'k'}
		for i := 0; i < maxChainReadsPerKeyMinute && spent < maxChainReadsPerMinute; i++ {
			if code := in.takeChainRead(key); code != 0 {
				t.Fatalf("read %d of key %d refused before the total: %d", i+1, k, code)
			}
			spent++
		}
	}
	if code := in.takeChainRead([]byte("a new key")); code != http.StatusTooManyRequests {
		t.Fatalf("a new key past the total answered %d", code)
	}
}
