package queuequorum

import (
	"context"
	"strings"
	"testing"
	"time"
)

// two providers that name the same node key do not count twice. Each certificate is valid under its
// own provider's present key, so the only reason to refuse the second is the shared node key.
func TestTwoProvidersOnOneNodeKeyCountOnce(t *testing.T) {
	entries, policy, f := resolveFixture(t)
	entries[1].Key = entries[0].Key
	entries[1].Cert = f.issue(f.accounts[1], entries[1].Provider, entries[0].Key, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	res, err := ResolveReplicas(context.Background(), f.genesis, []byte("q"), policy, entries, f.keys, time.Now(), SignedW)
	if err != nil {
		t.Fatalf("four usable replicas still reach W=3: %v", err)
	}
	if res.Usable != 4 {
		t.Fatalf("a shared node key must count once: %d usable, want 4", res.Usable)
	}
	var reason string
	for _, r := range res.Replicas {
		if r.Unavailable != nil && strings.Contains(r.Unavailable.Error(), "counts once") {
			reason = r.Unavailable.Error()
		}
	}
	if reason == "" {
		t.Fatal("the second provider on the shared key must be unavailable with the shared-key reason")
	}
}
