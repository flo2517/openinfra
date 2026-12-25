package orchestrator

import (
	"context"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
)

// activationWaiter reports a plain lease as still waiting for activation, and
// then as ended, the way the chain reads it before and after a late activation.
type activationWaiter struct {
	scriptedReleaser
	end blockchainbridge.LeaseEnd
}

func (a *activationWaiter) EndStoppedLease(_ context.Context, leaseID uint64, _ [32]byte, _ bool) (blockchainbridge.LeaseEnd, error) {
	a.ended = append(a.ended, leaseID)
	return a.end, nil
}

// A plain lease the chain still reads as Created, before its end, stays open:
// it is not marked released and it is checked, so a later sweep looks again.
func TestJanitorKeepsAPlainLeaseThatCanStillBeActivated(t *testing.T) {
	store := &fakeOpenLeases{leases: []workloadapi.OpenLease{{WorkloadID: "p", LeaseID: 7}}}
	releaser := &activationWaiter{end: blockchainbridge.LeaseWaitsForEnd}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.released) != 0 || len(store.checked) != 1 || len(releaser.ended) != 1 {
		t.Fatalf("released %v, checked %v, ended %v; want the lease left open and checked", store.released, store.checked, releaser.ended)
	}
}

// The provider activates the plain lease late: the next sweep completes it,
// and only then is it marked done.
func TestJanitorCompletesALatelyActivatedPlainLeaseOnTheNextSweep(t *testing.T) {
	store := &fakeOpenLeases{leases: []workloadapi.OpenLease{{WorkloadID: "p", LeaseID: 7}}}
	releaser := &activationWaiter{end: blockchainbridge.LeaseWaitsForEnd}
	janitor := NewLeaseJanitor(store, releaser, 0)
	if err := janitor.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	releaser.end = blockchainbridge.LeaseEnded
	if err := janitor.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.released) != 1 || store.released[0] != "p" {
		t.Fatalf("released = %v, want [p] once the next sweep completed it", store.released)
	}
}
