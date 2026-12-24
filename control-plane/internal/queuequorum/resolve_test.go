package queuequorum

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/pkg/tenantclient"
)

// resolveFixture builds a five-provider list whose commitment is the real one.
func resolveFixture(t *testing.T) ([]ReplicaEntry, [32]byte, *signedFixture) {
	t.Helper()
	f := newSignedFixture(t)
	var entries []ReplicaEntry
	var providers [][32]byte
	for _, r := range f.replicas {
		entries = append(entries, ReplicaEntry{Provider: r.Provider, Key: r.Key, Cert: r.Cert})
		providers = append(providers, r.Provider)
	}
	commitment, err := tenantclient.ReplicaSetCommitment(providers)
	if err != nil {
		t.Fatal(err)
	}
	return entries, commitment, f
}

func TestResolveAcceptsAFullListAgainstTheCommitment(t *testing.T) {
	entries, commitment, f := resolveFixture(t)
	out, stale, err := ResolveReplicas(context.Background(), f.genesis, commitment, entries, f.keys, time.Now(), SignedW)
	if err != nil || len(out) != SignedReplicas || len(stale) != 0 {
		t.Fatalf("a list that matches the commitment must resolve: %v (%d out, %d stale)", err, len(out), len(stale))
	}
}

func TestResolveRefusesAListThatDoesNotRecomputeTheCommitment(t *testing.T) {
	entries, _, f := resolveFixture(t)
	var wrong [32]byte
	wrong[0] = 1
	if _, _, err := ResolveReplicas(context.Background(), f.genesis, wrong, entries, f.keys, time.Now(), SignedW); err == nil {
		t.Fatal("a list that does not match the commitment must be refused whole (QG53)")
	}
}

func TestOneStaleEntryDoesNotStopAWSend(t *testing.T) {
	entries, commitment, f := resolveFixture(t)
	entries[0].Key[0] ^= 0xff // provider 0's listed node key no longer matches its certificate
	out, stale, err := ResolveReplicas(context.Background(), f.genesis, commitment, entries, f.keys, time.Now(), SignedW)
	if err != nil {
		t.Fatalf("four good entries still reach W=3: %v", err)
	}
	if len(out) != 4 || len(stale) != 1 {
		t.Fatalf("want 4 resolved and 1 stale, got %d and %d", len(out), len(stale))
	}
	if !strings.Contains(strings.Join(staleNames(stale), ","), "provider") {
		t.Fatal("the stale entry must name its provider")
	}
}

func TestTooManyStaleEntriesRefuseTheSend(t *testing.T) {
	entries, commitment, f := resolveFixture(t)
	for i := 0; i < 3; i++ {
		entries[i].Key[0] ^= 0xff
	}
	if _, stale, err := ResolveReplicas(context.Background(), f.genesis, commitment, entries, f.keys, time.Now(), SignedW); err == nil || len(stale) != 3 {
		t.Fatalf("two good entries cannot reach W=3; the send must be refused and name the stale providers: %v", err)
	}
}

func TestAnExpiredCertificateMakesItsEntryStale(t *testing.T) {
	entries, commitment, f := resolveFixture(t)
	entries[0].Cert = f.issue(f.accounts[0], entries[0].Provider, entries[0].Key, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	_, stale, err := ResolveReplicas(context.Background(), f.genesis, commitment, entries, f.keys, time.Now(), SignedW)
	if err != nil || len(stale) != 1 {
		t.Fatalf("an expired certificate is one stale entry, the rest still resolve: %v (%d stale)", err, len(stale))
	}
}
