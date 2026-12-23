package gatewaychain

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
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
	got, found, err := Leases{Chain: c}.LeaseFacts(pinned(), 7)
	if err != nil || !found || !got.Active || got.Consumer != [32]byte{4} {
		t.Fatalf("facts = %+v, %v, %v", got, found, err)
	}
}

func TestAnActiveLeaseAtItsEndIsNotLive(t *testing.T) {
	c := &fakeChain{head: "0xa", found: true, facts: blockchainbridge.LeaseFacts{Active: true, End: 100, BlockNumber: 100}}
	got, _, _ := Leases{Chain: c}.LeaseFacts(pinned(), 7)
	if got.Active {
		t.Fatal("an Active lease at its end block is live; it must not be")
	}
}

func TestOneHeadIsUsedForTheRead(t *testing.T) {
	c := &fakeChain{head: "0xa", found: true, facts: blockchainbridge.LeaseFacts{Active: true, End: 200, BlockNumber: 100}}
	if _, _, err := (Leases{Chain: c}).LeaseFacts(pinned(), 7); err != nil {
		t.Fatal(err)
	}
	if len(c.heads) != 1 || c.heads[0] != "0xa" {
		t.Fatalf("reads at heads %v, want one read at 0xa", c.heads)
	}
}

func TestAHeadReadFailureIsAnError(t *testing.T) {
	c := &fakeChain{err: errors.New("node down")}
	if _, _, err := (Leases{Chain: c}).LeaseFacts(pinned(), 7); err == nil {
		t.Fatal("an unreadable head returned no error")
	}
}

func TestAnUnknownLeaseIsNotFound(t *testing.T) {
	c := &fakeChain{head: "0xa", found: false}
	if _, found, _ := (Leases{Chain: c}).LeaseFacts(pinned(), 7); found {
		t.Fatal("an unknown lease was found")
	}
}

func TestReplicasReadTheGroupAtOneHead(t *testing.T) {
	c := &fakeChain{head: "0xb", found: true, group: []uint64{3, 4}}
	ctx := gateway.WithFinalizedHead(context.Background(), "0xb")
	got, found, err := Replicas{Chain: c}.ReplicaLeases(ctx, [32]byte{1}, [32]byte{2})
	if err != nil || !found || len(got) != 2 || got[0] != 3 {
		t.Fatalf("group = %v, %v, %v", got, found, err)
	}
	if len(c.heads) != 1 || c.heads[0] != "0xb" {
		t.Fatalf("reads at heads %v, want one read at 0xb", c.heads)
	}
}

// GC3b: the reader uses the pinned head, and refuses when none is pinned.
func TestAPinnedHeadIsUsedInPlaceOfAFreshRead(t *testing.T) {
	c := &fakeChain{head: "0xfresh", found: true, facts: blockchainbridge.LeaseFacts{Active: true, End: 200, BlockNumber: 100}}
	ctx := gateway.WithFinalizedHead(context.Background(), "0xpinned")
	if _, _, err := (Leases{Chain: c}).LeaseFacts(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if len(c.heads) != 1 || c.heads[0] != "0xpinned" {
		t.Fatalf("reads at heads %v, want the pinned head 0xpinned", c.heads)
	}
}

func TestAReadWithoutAPinnedHeadRefuses(t *testing.T) {
	c := &fakeChain{head: "0xfresh", found: true, facts: blockchainbridge.LeaseFacts{Active: true, End: 200, BlockNumber: 100}}
	if _, _, err := (Leases{Chain: c}).LeaseFacts(context.Background(), 7); !errors.Is(err, ErrNoPinnedHead) {
		t.Fatalf("err = %v; want ErrNoPinnedHead", err)
	}
	if _, _, err := (Replicas{Chain: c}).ReplicaLeases(context.Background(), [32]byte{}, [32]byte{}); !errors.Is(err, ErrNoPinnedHead) {
		t.Fatalf("replicas err = %v; want ErrNoPinnedHead", err)
	}
	if len(c.heads) != 0 {
		t.Fatalf("a read happened without a pinned head: %v", c.heads)
	}
}

// pinned is the context the intake gives every decision: one finalized head.
func pinned() context.Context {
	return gateway.WithFinalizedHead(context.Background(), "0xa")
}
