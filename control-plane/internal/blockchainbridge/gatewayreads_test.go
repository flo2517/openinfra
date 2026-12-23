package blockchainbridge

import (
	"context"
	"encoding/binary"
	"testing"
)

// The group is written by the chain's own encoder (installGroup) under the chain's
// own key, so a reader that builds a different key or decodes another layout finds
// nothing and fails the test.

func TestTheGroupIsReadUnderItsConsumerAndCommitment(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	var consumer, other [32]byte
	consumer[0], other[0] = 0xC1, 0xC2
	req := sampleGroupRequest()
	installGroup(t, chain, consumer, req, []uint64{3, 4})

	got, found, err := registrar.ReplicaLeasesAt(context.Background(), fakeScheduleHead, consumer, req.GroupCommitment)
	if err != nil || !found || len(got) != 2 || got[0] != 3 || got[1] != 4 {
		t.Fatalf("group = %v, %v, %v; want leases 3 and 4", got, found, err)
	}
	// The same commitment under another consumer is a different group: not found.
	if _, found, _ := registrar.ReplicaLeasesAt(context.Background(), fakeScheduleHead, other, req.GroupCommitment); found {
		t.Fatal("a commitment alone named a group; the consumer must be part of the key")
	}
}

func TestAnUnknownGroupIsNotFound(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	if _, found, err := registrar.ReplicaLeasesAt(context.Background(), fakeScheduleHead, [32]byte{1}, [32]byte{2}); found || err != nil {
		t.Fatalf("found = %v, err = %v; want not found and no error", found, err)
	}
}

func TestALeaseIsReadWithItsEndAndTheBlockItWasReadAt(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 100}
	registrar := newScheduleTestRegistrar(t, chain)
	value := make([]byte, 105)
	copy(value[32:64], []byte{0xAA}) // consumer
	binary.LittleEndian.PutUint32(value[96:100], 1)
	binary.LittleEndian.PutUint32(value[100:104], 50) // end
	value[104] = leaseStateActive
	chain.put(leaseStorageKey(7), value)

	got, found, err := registrar.FinalizedLeaseFactsAt(context.Background(), fakeScheduleHead, 7)
	if err != nil || !found {
		t.Fatalf("found = %v, err = %v", found, err)
	}
	if !got.Active || got.End != 50 || got.BlockNumber != 100 || got.Consumer[0] != 0xAA {
		t.Fatalf("facts = %+v; want Active, end 50, block 100, consumer 0xAA", got)
	}
}
