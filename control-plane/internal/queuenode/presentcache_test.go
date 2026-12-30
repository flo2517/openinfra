package queuenode

import (
	"context"
	"errors"
	"testing"
	"time"
)

// QG105: a failed read counts like a successful one for the refresh window, so a chain that does not
// answer cannot be asked without end, and a key is used only while it is no older than presentMaxAge.
func TestPresentCacheFailedReadsAreRateLimited(t *testing.T) {
	var c presentCache
	var p [32]byte
	p[0] = 1
	reads := 0
	fail := func(context.Context, [32]byte) ([32]byte, error) { reads++; return [32]byte{}, errors.New("down") }
	now := time.Unix(1000, 0)
	for i := 0; i < 1000; i++ {
		if _, err := c.get(context.Background(), now, p, fail); err == nil {
			t.Fatal("a key came from a chain that does not answer")
		}
	}
	if reads != 1 {
		t.Fatalf("1000 requests in one window caused %d reads, want 1", reads)
	}
	now = now.Add(presentRefreshEvery)
	if _, err := c.get(context.Background(), now, p, fail); err == nil || reads != 2 {
		t.Fatalf("after the window: reads=%d err=%v, want a second read and a refusal", reads, err)
	}
}

// A good key is used while the chain is down, but only up to presentMaxAge after its last read.
func TestPresentCacheKeepsAGoodKeyOnlyWhileItIsFresh(t *testing.T) {
	var c presentCache
	var p, key [32]byte
	p[0], key[0] = 1, 9
	ok := func(context.Context, [32]byte) ([32]byte, error) { return key, nil }
	down := func(context.Context, [32]byte) ([32]byte, error) { return [32]byte{}, errors.New("down") }
	now := time.Unix(2000, 0)
	if got, err := c.get(context.Background(), now, p, ok); err != nil || got != key {
		t.Fatalf("first read: %v %v", got, err)
	}
	now = now.Add(presentRefreshEvery)
	if got, err := c.get(context.Background(), now, p, down); err != nil || got != key {
		t.Fatalf("chain down while the key is fresh: %v %v", got, err)
	}
	now = now.Add(presentMaxAge)
	if _, err := c.get(context.Background(), now, p, down); err == nil {
		t.Fatal("a key older than presentMaxAge was used while the chain is down")
	}
}
