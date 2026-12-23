package queueregistry

import (
	"bytes"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// setupFixture builds an owner whose account is the policy's owner, a chain
// record at the given version, and a bundle signed by that owner.
type setupFixture struct {
	owner    *compositesig.PrivateKey
	chain    *fakeChain
	queueID  []byte
	policy   tenantclient.QueuePolicy
	replicas [32]byte
	version  uint32
	bundle   *Bundle
}

func newSetupFixture(t *testing.T, version uint32) *setupFixture {
	t.Helper()
	owner, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	pub := owner.PublicKey()
	var acct [32]byte
	copy(acct[:], pub[:32])
	producer, _ := compositesig.GenerateKey(compositesig.Composite65)
	f := &setupFixture{owner: owner, queueID: []byte("orders"), version: version}
	f.policy = tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3,
		Owner: acct, Producers: [][]byte{producer.PublicKey()}, Consumers: [][32]byte{{2}}}
	f.replicas, err = tenantclient.ReplicaSetCommitment([][32]byte{{9}, {8}})
	if err != nil {
		t.Fatal(err)
	}
	ph, err := tenantclient.PolicyHash(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	f.chain = &fakeChain{height: 1000, records: map[[32]byte]Record{
		tenantclient.QueueIDHash(acct, f.queueID): {Found: true, Version: version,
			Commitment: tenantclient.QueueCommitment(f.queueID, acct, f.replicas, ph)},
	}}
	f.bundle, err = NewBundle(owner, f.queueID, version, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestInstallAdmitsTheOwnersBundle(t *testing.T) {
	f := newSetupFixture(t, 3)
	s := NewStore()
	a, err := s.Install(f.chain, f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.Admitted(f.queueID)
	if !ok || got != a || a.Version != 3 {
		t.Fatalf("installed admission not found or wrong version: %+v", got)
	}
}

// Installing the same bundle again keeps the installed admission: idempotent.
func TestInstallIsIdempotent(t *testing.T) {
	f := newSetupFixture(t, 1)
	s := NewStore()
	first, err := s.Install(f.chain, f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewBundle(f.owner, f.queueID, 1, f.policy, f.replicas) // new signature, same content
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Install(f.chain, again)
	if err != nil {
		t.Fatalf("the same policy again must be accepted: %v", err)
	}
	if second != first {
		t.Fatal("re-installing the same policy must keep the installed admission")
	}
}

// A bundle whose version is not the chain's is refused: an older one, and a newer one not yet on chain.
func TestInstallRefusesAnotherVersionThanTheChain(t *testing.T) {
	f := newSetupFixture(t, 3)
	s := NewStore()
	older, err := NewBundle(f.owner, f.queueID, 2, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(f.chain, older); !errors.Is(err, ErrPolicyVersion) {
		t.Fatalf("an older policy than the chain's must be refused, got %v", err)
	}
	newer, err := NewBundle(f.owner, f.queueID, 4, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(f.chain, newer); !errors.Is(err, ErrPolicyVersion) {
		t.Fatalf("a policy newer than the chain's must be refused, got %v", err)
	}
}

// Once a newer version is installed, the store refuses an older one, even when
// the chain's record reports the older version (the commitment is the same
// across versions, so only the version tells them apart).
func TestStoreRefusesAnOlderInstalledVersion(t *testing.T) {
	f := newSetupFixture(t, 2)
	s := NewStore()
	if _, err := s.Install(f.chain, f.bundle); err != nil {
		t.Fatal(err)
	}
	id := tenantclient.QueueIDHash(f.policy.Owner, f.queueID)
	rec := f.chain.records[id]
	rec.Version = 1
	f.chain.records[id] = rec
	older, err := NewBundle(f.owner, f.queueID, 1, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(f.chain, older); !errors.Is(err, ErrOlderPolicy) {
		t.Fatalf("want an older-policy refusal, got %v", err)
	}
	if got, _ := s.Admitted(f.queueID); got.Version != 2 {
		t.Fatalf("the installed version must stay 2, got %d", got.Version)
	}
}

// Changing the policy under the same signature fails verification.
func TestTamperedPolicyFailsTheSignature(t *testing.T) {
	f := newSetupFixture(t, 1)
	other, _ := compositesig.GenerateKey(compositesig.Composite65)
	b := *f.bundle
	b.Policy.Producers = append([][]byte{}, f.bundle.Policy.Producers...)
	b.Policy.Producers = append(b.Policy.Producers, other.PublicKey())
	if err := b.Verify(); err == nil {
		t.Fatal("a changed policy under the owner's signature must fail")
	}
}

// A bundle signed by a key that is not the policy's owner fails.
func TestBundleFromAnotherAccountFails(t *testing.T) {
	f := newSetupFixture(t, 1)
	stranger, _ := compositesig.GenerateKey(compositesig.Composite65)
	if _, err := NewBundle(stranger, f.queueID, 1, f.policy, f.replicas); err == nil {
		t.Fatal("a wallet that is not the owner must not sign a bundle")
	}
	b := *f.bundle
	b.OwnerKey = stranger.PublicKey()
	if err := b.Verify(); err == nil {
		t.Fatal("a bundle carrying another account's key must fail")
	}
}

// The file codec round-trips and still verifies.
func TestBundleFileRoundTrip(t *testing.T) {
	f := newSetupFixture(t, 1)
	raw, err := MarshalBundle(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := back.Verify(); err != nil {
		t.Fatalf("parsed bundle must verify: %v", err)
	}
	if !bytes.Equal(back.OwnerKey, f.bundle.OwnerKey) || back.ReplicaSet != f.bundle.ReplicaSet || back.Version != 1 {
		t.Fatal("parsed bundle differs from the signed one")
	}
}

// Queue ids belong to an owner. A second owner registering the same raw id on
// chain must not replace the installed admission, even at a higher version.
func TestStoreRefusesAnotherOwnerWithTheSameQueueID(t *testing.T) {
	f := newSetupFixture(t, 1)
	s := NewStore()
	if _, err := s.Install(f.chain, f.bundle); err != nil {
		t.Fatal(err)
	}
	other := newSetupFixture(t, 2) // another owner, same raw queue id "orders"
	for id, rec := range other.chain.records {
		f.chain.records[id] = rec
	}
	second, err := NewBundle(other.owner, other.queueID, 2, other.policy, other.replicas)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(f.chain, second); !errors.Is(err, ErrOtherOwner) {
		t.Fatalf("want an other-owner refusal, got %v", err)
	}
	if got, _ := s.Admitted(f.queueID); got.Policy.Owner != f.policy.Owner || got.Version != 1 {
		t.Fatalf("the first owner's admission must stay, got owner %x version %d", got.Policy.Owner, got.Version)
	}
}
