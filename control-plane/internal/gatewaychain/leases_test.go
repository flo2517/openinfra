package gatewaychain

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

type fakeChain struct {
	head  string
	facts blockchainbridge.LeaseFacts
	found bool
	err   error
	group []uint64
	heads []string // the heads the reads were taken at, in order
}

func (f *fakeChain) ReadHead(context.Context) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.head, nil
}

func (f *fakeChain) FinalizedLeaseFactsAt(_ context.Context, head string, _ uint64) (blockchainbridge.LeaseFacts, bool, error) {
	f.heads = append(f.heads, head)
	return f.facts, f.found, f.err
}

func (f *fakeChain) ReplicaLeasesAt(_ context.Context, head string, _, _ [32]byte) ([]uint64, bool, error) {
	f.heads = append(f.heads, head)
	return f.group, f.found, f.err
}

func TestAnActiveLeaseBeforeItsEndIsLive(t *testing.T) {
	c := &fakeChain{head: "0xa", found: true, facts: blockchainbridge.LeaseFacts{Active: true, Consumer: [32]byte{4}, End: 200, BlockNumber: 100}}
	got, found, err := Leases{Chain: c}.LeaseFacts(context.Background(), 7)
	if err != nil || !found || !got.Active || got.Consumer != [32]byte{4} {
		t.Fatalf("facts = %+v, %v, %v", got, found, err)
	}
}

func TestAnActiveLeaseAtItsEndIsNotLive(t *testing.T) {
	c := &fakeChain{head: "0xa", found: true, facts: blockchainbridge.LeaseFacts{Active: true, End: 100, BlockNumber: 100}}
	got, _, _ := Leases{Chain: c}.LeaseFacts(context.Background(), 7)
	if got.Active {
		t.Fatal("an Active lease at its end block is live; it must not be")
	}
}

func TestOneHeadIsUsedForTheRead(t *testing.T) {
	c := &fakeChain{head: "0xa", found: true, facts: blockchainbridge.LeaseFacts{Active: true, End: 200, BlockNumber: 100}}
	if _, _, err := (Leases{Chain: c}).LeaseFacts(context.Background(), 7); err != nil {
		t.Fatal(err)
	}
	if len(c.heads) != 1 || c.heads[0] != "0xa" {
		t.Fatalf("reads at heads %v, want one read at 0xa", c.heads)
	}
}

func TestAHeadReadFailureIsAnError(t *testing.T) {
	c := &fakeChain{err: errors.New("node down")}
	if _, _, err := (Leases{Chain: c}).LeaseFacts(context.Background(), 7); err == nil {
		t.Fatal("an unreadable head returned no error")
	}
}

func TestAnUnknownLeaseIsNotFound(t *testing.T) {
	c := &fakeChain{head: "0xa", found: false}
	if _, found, _ := (Leases{Chain: c}).LeaseFacts(context.Background(), 7); found {
		t.Fatal("an unknown lease was found")
	}
}

func TestReplicasReadTheGroupAtOneHead(t *testing.T) {
	c := &fakeChain{head: "0xb", found: true, group: []uint64{3, 4}}
	got, found, err := Replicas{Chain: c}.ReplicaLeases(context.Background(), [32]byte{1}, [32]byte{2})
	if err != nil || !found || len(got) != 2 || got[0] != 3 {
		t.Fatalf("group = %v, %v, %v", got, found, err)
	}
	if len(c.heads) != 1 || c.heads[0] != "0xb" {
		t.Fatalf("reads at heads %v, want one read at 0xb", c.heads)
	}
}
