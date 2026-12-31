package queueregistry

import (
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// ownerKeyOf is the account's key in force in a fixture where the owner has not changed its key.
func ownerKeyOf(f *setupFixture) [32]byte {
	var k [32]byte
	copy(k[:], f.owner.PublicKey()[:32])
	return k
}

// successorBundle signs the fixture's policy with a key that replaced the account's first key. The account
// stays the same; only the signing key differs.
func successorBundle(t *testing.T, f *setupFixture) (*Bundle, [32]byte) {
	t.Helper()
	successor, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	core, err := bundleCore(f.queueID, 1, f.policy, f.replicas, f.nonce)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := successor.Sign(SetupContext, core)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], successor.PublicKey()[:32])
	return &Bundle{QueueID: f.queueID, Nonce: f.nonce, Version: 1, OwnerKey: successor.PublicKey(),
		Policy: f.policy, ReplicaSet: f.replicas, Signature: sig}, key
}

// A version the chain holds, signed by the account's key in force after a change, installs: a queue node that
// starts after the change takes the file the new key wrote. Before this change it was refused, which closed the
// queue at the first change of key (ADR-045 Amendment 12).
func TestAFileSignedByTheSuccessorKeyInstallsWhenTheChainHoldsIt(t *testing.T) {
	f := newSetupFixture(t, 1)
	b, successor := successorBundle(t, f)
	if err := b.Verify(successor); err != nil {
		t.Fatalf("the file must verify under the key in force: %v", err)
	}
	if err := b.Verify(ownerKeyOf(f)); err == nil {
		t.Fatal("the file must not verify under the replaced key")
	}
	if _, err := NewStore().Install(f.chain, b); err != nil {
		t.Fatalf("a recorded version signed by the key in force must install: %v", err)
	}
}

// A file whose commitment the chain does not hold is refused, whichever key signed it.
func TestAFileTheChainDoesNotHoldIsRefused(t *testing.T) {
	f := newSetupFixture(t, 1)
	changed := f.policy
	changed.Producers = append([][]byte{}, f.policy.Producers...)
	stranger, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	changed.Producers = append(changed.Producers, stranger.PublicKey())
	core, err := bundleCore(f.queueID, 1, changed, f.replicas, f.nonce)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := stranger.Sign(SetupContext, core)
	if err != nil {
		t.Fatal(err)
	}
	forged := &Bundle{QueueID: f.queueID, Nonce: f.nonce, Version: 1, OwnerKey: stranger.PublicKey(),
		Policy: changed, ReplicaSet: f.replicas, Signature: sig}
	if _, err := NewStore().Install(f.chain, forged); err == nil {
		t.Fatal("a policy the chain does not hold must not install, whichever key signed it")
	}
}

// VerifyRecorded needs the chain's commitment and version: a different version or commitment is refused.
func TestVerifyRecordedNeedsTheChainsCommitmentAndVersion(t *testing.T) {
	f := newSetupFixture(t, 1)
	b, _ := successorBundle(t, f)
	ph, err := tenantclientPolicyHash(f)
	if err != nil {
		t.Fatal(err)
	}
	c := tenantclientCommitment(f, ph)
	if err := b.VerifyRecorded(c, 1); err != nil {
		t.Fatalf("the chain's commitment and version must verify: %v", err)
	}
	if err := b.VerifyRecorded(c, 2); err == nil {
		t.Fatal("a version the chain does not hold must not verify")
	}
	var other [32]byte
	other[0] = 0xff
	if err := b.VerifyRecorded(other, 1); err == nil {
		t.Fatal("another commitment must not verify")
	}
}

func tenantclientPolicyHash(f *setupFixture) ([32]byte, error) {
	return tenantclient.PolicyHash(f.policy)
}

func tenantclientCommitment(f *setupFixture, ph [32]byte) [32]byte {
	return tenantclient.QueueCommitment(f.queueID, f.policy.Owner, f.replicas, ph)
}
