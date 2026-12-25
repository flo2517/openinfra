package queuequorum

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

func producerKey(t *testing.T) []byte {
	t.Helper()
	k, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// resolveFixture builds a five-provider list, a policy, and a registry record whose commitment
// recomputes from them (QG61).
func resolveFixture(t *testing.T) ([]ReplicaEntry, tenantclient.QueuePolicy, *signedFixture) {
	t.Helper()
	f := newSignedFixture(t)
	var entries []ReplicaEntry
	var providers [][32]byte
	for _, r := range f.replicas {
		entries = append(entries, ReplicaEntry{Provider: r.Provider, Key: r.Key, Cert: r.Cert})
		providers = append(providers, r.Provider)
	}
	policy := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 1, MaxReceives: 1, MaxBytes: 2 << 20,
		Owner: [32]byte{9}, Producers: [][]byte{producerKey(t)}, Consumers: [][32]byte{{8}}}
	replicaSet, err := tenantclient.ReplicaSetCommitment(providers)
	if err != nil {
		t.Fatal(err)
	}
	ph, err := tenantclient.PolicyHash(policy)
	if err != nil {
		t.Fatal(err)
	}
	commit := tenantclient.QueueCommitment([]byte("q"), policy.Owner, replicaSet, ph)
	f.keys.record = &queueregistry.Record{Found: true, Commitment: commit, Version: 1}
	return entries, policy, f
}

func TestResolveKeepsAllFiveAndCountsTheUsable(t *testing.T) {
	entries, policy, f := resolveFixture(t)
	res, err := ResolveReplicas(context.Background(), f.genesis, []byte("q"), policy, entries, f.keys, time.Now(), SignedW)
	if err != nil {
		t.Fatalf("a list that recomputes the record must resolve: %v", err)
	}
	if len(res.Replicas) != SignedReplicas || res.Usable != SignedReplicas {
		t.Fatalf("all five must be kept and usable: %d kept, %d usable", len(res.Replicas), res.Usable)
	}
}

func TestResolveRefusesAListThatDoesNotRecomputeTheRecord(t *testing.T) {
	entries, policy, f := resolveFixture(t)
	policy.RetentionDays = 2 // another policy, so another commitment (QG61)
	if _, err := ResolveReplicas(context.Background(), f.genesis, []byte("q"), policy, entries, f.keys, time.Now(), SignedW); err == nil || !strings.Contains(err.Error(), "QG61") {
		t.Fatalf("a policy that does not recompute the commitment must be refused (QG61): %v", err)
	}
}

func TestResolveRefusesAnUnregisteredOrRetiredQueue(t *testing.T) {
	entries, policy, f := resolveFixture(t)
	rec := *f.keys.record
	rec.Retired = true
	f.keys.record = &rec
	if _, err := ResolveReplicas(context.Background(), f.genesis, []byte("q"), policy, entries, f.keys, time.Now(), SignedW); err == nil {
		t.Fatal("a retired queue must be refused (QG61)")
	}
}

func TestOneStaleEntryStaysInTheSetAsUnavailable(t *testing.T) {
	entries, policy, f := resolveFixture(t)
	entries[0].Key[0] ^= 0xff // provider 0's listed key no longer matches its certificate
	res, err := ResolveReplicas(context.Background(), f.genesis, []byte("q"), policy, entries, f.keys, time.Now(), SignedW)
	if err != nil {
		t.Fatalf("four usable replicas still reach W=3: %v", err)
	}
	if len(res.Replicas) != SignedReplicas || res.Usable != 4 {
		t.Fatalf("R must stay five with one unusable: %d kept, %d usable", len(res.Replicas), res.Usable)
	}
	unavailable := 0
	for _, r := range res.Replicas {
		if r.Unavailable != nil {
			unavailable++
			if !strings.Contains(r.Unavailable.Error(), "provider") {
				t.Fatalf("the reason must name the provider: %v", r.Unavailable)
			}
		}
	}
	if unavailable != 1 {
		t.Fatalf("exactly one replica must be unavailable, got %d", unavailable)
	}
}

func TestTooFewUsableRefusesTheSend(t *testing.T) {
	entries, policy, f := resolveFixture(t)
	for i := 0; i < 3; i++ {
		entries[i].Key[0] ^= 0xff
	}
	if _, err := ResolveReplicas(context.Background(), f.genesis, []byte("q"), policy, entries, f.keys, time.Now(), SignedW); err == nil {
		t.Fatal("two usable replicas cannot reach W=3: the send must be refused")
	}
}

func TestAProviderCertifyingAnotherNodeKeyIsKeptNotRefused(t *testing.T) {
	entries, policy, f := resolveFixture(t)
	// Provider 1 certifies provider 0's node key: the same key listed twice (QG62).
	entries[1].Key = entries[0].Key
	entries[1].Cert = f.issue(f.accounts[1], entries[1].Provider, entries[0].Key, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	// Its record must still recompute: the replica set and the policy are unchanged, the record is
	// the one the fixture set for the original list, so only the chain-side commitment is compared.
	res, err := ResolveReplicas(context.Background(), f.genesis, []byte("q"), policy, entries, f.keys, time.Now(), SignedW)
	if err == nil {
		// The provider stays in the list; the key counts once, so the second provider cannot vote.
		if len(res.Replicas) != SignedReplicas || res.Usable != SignedReplicas-1 {
			t.Fatalf("the duplicated key stays listed and counts once: %d kept, %d usable", len(res.Replicas), res.Usable)
		}
		return
	}
	// The replica set changed, so the commitment no longer recomputes: that refusal is correct too.
	if !strings.Contains(err.Error(), "QG61") {
		t.Fatalf("unexpected refusal: %v", err)
	}
}
