package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

// readersBundle is a bundle for one queue with the given readers. Signing is
// not needed here: the planning reads the policy only. The producer key must be a
// real composite key, because the policy hash checks it.
func readersBundle(t *testing.T, readers ...[32]byte) *queueregistry.Bundle {
	t.Helper()
	owner := [32]byte{1}
	pol := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3,
		MaxBytes: 2 << 20, Owner: owner, Producers: [][]byte{quorumProducer(t).PublicKey()}, Consumers: readers}
	return &queueregistry.Bundle{QueueID: bytes.Repeat([]byte{5}, 32), Version: 1, Policy: pol, ReplicaSet: [32]byte{7}}
}

func reader(b byte) [32]byte { return [32]byte{b, b, b} }

// Adding a reader keeps the readers already there, and the writers, the owner
// and the replica set.
func TestAddingAReaderKeepsTheOtherReadersAndTheWriters(t *testing.T) {
	b := readersBundle(t, reader(2), reader(3))
	plan, err := planReaders(b, [][32]byte{reader(4)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := [][32]byte{reader(2), reader(3), reader(4)}; !equalReaders(plan.policy.Consumers, want) {
		t.Fatalf("readers after the add = %v, want %v", plan.policy.Consumers, want)
	}
	if !bytes.Equal(plan.policy.Producers[0], b.Policy.Producers[0]) || plan.policy.Owner != b.Policy.Owner ||
		plan.policy.WriteQuorum != b.Policy.WriteQuorum || plan.policy.MaxBytes != b.Policy.MaxBytes {
		t.Fatal("the writers, the owner or the limits changed")
	}
	if len(plan.lines) != 1 || plan.lines[0] != "+ reader "+readerHex(reader(4)) {
		t.Fatalf("the preview must show exactly the added reader, got %q", plan.lines)
	}
}

// Removing a reader keeps the rest.
func TestRemovingAReaderKeepsTheRest(t *testing.T) {
	b := readersBundle(t, reader(2), reader(3), reader(4))
	plan, err := planReaders(b, nil, [][32]byte{reader(3)})
	if err != nil {
		t.Fatal(err)
	}
	if want := [][32]byte{reader(2), reader(4)}; !equalReaders(plan.policy.Consumers, want) {
		t.Fatalf("readers after the removal = %v, want %v", plan.policy.Consumers, want)
	}
	if len(plan.lines) != 1 || plan.lines[0] != "- reader "+readerHex(reader(3)) {
		t.Fatalf("the preview must show exactly the removed reader, got %q", plan.lines)
	}
}

// The new commitment differs from the bundle's, so the chain must be updated.
func TestAReaderChangeMovesTheCommitment(t *testing.T) {
	b := readersBundle(t, reader(2))
	plan, err := planReaders(b, [][32]byte{reader(3)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.commitment == bundleCommitment(b) {
		t.Fatal("a reader change must change the commitment")
	}
}

// A queue keeps at least one reader, and a change must change something.
func TestRefusesAnEmptyReaderListAndANoOpChange(t *testing.T) {
	b := readersBundle(t, reader(2))
	if _, err := planReaders(b, nil, [][32]byte{reader(2)}); err == nil {
		t.Fatal("removing the last reader must be refused")
	}
	if _, err := planReaders(b, [][32]byte{reader(2)}, nil); err == nil {
		t.Fatal("adding a reader who is already there must be refused")
	}
	if _, err := planReaders(b, nil, [][32]byte{reader(9)}); err == nil {
		t.Fatal("removing a reader who is not there must be refused")
	}
	if _, err := planReaders(b, [][32]byte{reader(3)}, [][32]byte{reader(3)}); err == nil {
		t.Fatal("the same reader in --add and --remove must be refused")
	}
	if _, err := planReaders(b, [][32]byte{reader(3), reader(3)}, nil); err == nil {
		t.Fatal("the same reader twice in --add must be refused")
	}
}

// A bundle the chain has moved past is refused: the readers would be planned on
// a policy that is no longer the one on chain.
func TestAStaleBundleIsRefused(t *testing.T) {
	b := readersBundle(t, reader(2))
	current := queueregistry.Record{Found: true, Version: b.Version, Commitment: bundleCommitment(b)}
	if err := checkNotStale(b, current); err != nil {
		t.Fatalf("a bundle that matches the chain must pass: %v", err)
	}
	moved := current
	moved.Version++
	if err := checkNotStale(b, moved); err == nil {
		t.Fatal("a bundle behind the chain's version must be refused")
	}
	other := current
	other.Commitment[0] ^= 1
	if err := checkNotStale(b, other); err == nil {
		t.Fatal("a bundle whose commitment differs from the chain's must be refused")
	}
	if err := checkNotStale(b, queueregistry.Record{Found: true, Version: b.Version, Commitment: current.Commitment, Retired: true}); err == nil {
		t.Fatal("a retired queue takes no reader change")
	}
	if err := checkNotStale(b, queueregistry.Record{}); err == nil {
		t.Fatal("a queue the chain does not show must be refused")
	}
}

// update_commitment is pallet 24, call 1, then the queue id hash and the commitment.
func TestUpdateCommitmentCallEncoding(t *testing.T) {
	idHash, commitment := [32]byte{0xA1}, [32]byte{0xB2}
	call := tenantclient.EncodeQueueUpdateCommitmentCall(idHash, commitment)
	want := append([]byte{tenantclient.QueueRegistryPalletIndex, tenantclient.QueueUpdateCommitmentCallIndex}, idHash[:]...)
	want = append(want, commitment[:]...)
	if !bytes.Equal(call, want) {
		t.Fatalf("encoding = %x, want %x", call, want)
	}
}

func equalReaders(a, b [][32]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Before anything is signed, the change says how long a removed reader can still
// read, and that every node must restart with the new bundle.
func TestTheChangeStatesTheDelayBeforeItIsSigned(t *testing.T) {
	lines := readerChangeWarnings()
	text := strings.Join(lines, "\n")
	for _, want := range []string{"100 blocks", "about 5 minutes", "300 blocks", "about 15 minutes", "restart", "--bundle"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the warning must contain %q, got:\n%s", want, text)
		}
	}
}
