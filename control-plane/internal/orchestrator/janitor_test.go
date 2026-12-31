package orchestrator

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
)

type fakeOpenLeases struct {
	leases   []workloadapi.OpenLease
	released []string
	checked  []string
	listErr  error
	markErr  error
	orders   []workloadapi.UnresolvedOrder
	late     []workloadapi.OpenLease
	expiries []uint64
}

func (f *fakeOpenLeases) ListOpenLeases(context.Context, int) ([]workloadapi.OpenLease, error) {
	return f.leases, f.listErr
}

func (f *fakeOpenLeases) MarkLeaseChecked(_ context.Context, workloadID string) error {
	f.checked = append(f.checked, workloadID)
	return nil
}

func (f *fakeOpenLeases) MarkLeaseReleased(_ context.Context, workloadID string) error {
	f.released = append(f.released, workloadID)
	return f.markErr
}

func (f *fakeOpenLeases) ListUnresolvedOrders(context.Context, int) ([]workloadapi.UnresolvedOrder, error) {
	return f.orders, nil
}

func (f *fakeOpenLeases) RecordLateLease(_ context.Context, workloadID, _ string, leaseID uint64, _ [32]byte) error {
	f.late = append(f.late, workloadapi.OpenLease{WorkloadID: workloadID, LeaseID: leaseID})
	return nil
}

func (f *fakeOpenLeases) MarkOrderExpiry(_ context.Context, _ string, block uint64) error {
	f.expiries = append(f.expiries, block)
	return nil
}

func (s *scriptedReleaser) LookupOrder(context.Context, [32]byte) (blockchainbridge.OrderLookup, error) {
	return s.lookup, s.lookupErr
}

type scriptedReleaser struct {
	lookup    blockchainbridge.OrderLookup
	lookupErr error
	results   map[uint64]blockchainbridge.ReleaseResult
	errs      map[uint64]error
	called    []uint64
	endErr    error
	ended     []uint64
	end       blockchainbridge.LeaseEnd
	kept      []bool
}

func (s *scriptedReleaser) EndStoppedLease(_ context.Context, leaseID uint64, _ [32]byte, keepToTerm bool) (blockchainbridge.LeaseEnd, error) {
	s.ended = append(s.ended, leaseID)
	s.kept = append(s.kept, keepToTerm)
	if s.end != 0 {
		return s.end, s.endErr
	}
	return blockchainbridge.LeaseEnded, s.endErr
}

func (s *scriptedReleaser) ReleaseUnstartedLease(_ context.Context, leaseID uint64) (blockchainbridge.ReleaseResult, error) {
	s.called = append(s.called, leaseID)
	return s.results[leaseID], s.errs[leaseID]
}

func twoLeases() []workloadapi.OpenLease {
	return []workloadapi.OpenLease{{WorkloadID: "a", LeaseID: 1<<32 + 1}, {WorkloadID: "b", LeaseID: 1<<32 + 2}}
}

// Every finished outcome marks the workload done; a lease that is not yet due
// is left for a later sweep (not marked).
func TestJanitorMarksFinishedOutcomesAndLeavesNotYetDueAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		outcome blockchainbridge.ReleaseOutcome
		marked  bool
		ended   int
	}{
		"released":     {blockchainbridge.ReleaseReleased, true, 0},
		"already-gone": {blockchainbridge.ReleaseAlreadyGone, true, 1},
		"confirmed":    {blockchainbridge.ReleaseDeploymentConfirmed, true, 1},
		"not-yet-due":  {blockchainbridge.ReleaseNotYetDue, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeOpenLeases{leases: twoLeases()[:1]}
			releaser := &scriptedReleaser{results: map[uint64]blockchainbridge.ReleaseResult{1<<32 + 1: {Outcome: tc.outcome, BlocksRemaining: 10}}}
			if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := len(store.released) == 1; got != tc.marked {
				t.Fatalf("marked = %t, want %t", got, tc.marked)
			}
			if len(releaser.ended) != tc.ended {
				t.Fatalf("ended %v, want %d", releaser.ended, tc.ended)
			}
			if got := len(store.checked) == 1; got != !tc.marked {
				t.Fatalf("checked = %t, want %t: a lease left open is checked so the next sweep looks at others first", got, !tc.marked)
			}
		})
	}
}

// One lease's failure must not block the rest of the batch, and the failed one
// is not marked (it is retried on a later sweep).
func TestJanitorContinuesPastAFailingRelease(t *testing.T) {
	store := &fakeOpenLeases{leases: twoLeases()}
	releaser := &scriptedReleaser{
		errs:    map[uint64]error{1<<32 + 1: blockchainbridge.ErrReleaseNotFinalized},
		results: map[uint64]blockchainbridge.ReleaseResult{1<<32 + 2: {Outcome: blockchainbridge.ReleaseReleased}},
	}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(releaser.called) != 2 {
		t.Fatalf("called %v, want both leases attempted", releaser.called)
	}
	if len(store.released) != 1 || store.released[0] != "b" {
		t.Fatalf("released = %v, want only b", store.released)
	}
}

// A store failure while recording is logged and the lease is simply
// re-checked next sweep -- the chain side is idempotent.
func TestJanitorSurvivesAFailedMark(t *testing.T) {
	store := &fakeOpenLeases{leases: twoLeases(), markErr: errors.New("db down")}
	releaser := &scriptedReleaser{results: map[uint64]blockchainbridge.ReleaseResult{
		1<<32 + 1: {Outcome: blockchainbridge.ReleaseReleased}, 1<<32 + 2: {Outcome: blockchainbridge.ReleaseReleased},
	}}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatalf("a failed mark must not fail the sweep: %v", err)
	}
	if len(releaser.called) != 2 {
		t.Fatalf("called %v", releaser.called)
	}
}

func TestJanitorSurfacesAListFailure(t *testing.T) {
	store := &fakeOpenLeases{listErr: errors.New("db down")}
	if err := NewLeaseJanitor(store, &scriptedReleaser{}, 0).Sweep(context.Background()); err == nil {
		t.Fatal("a list failure must surface")
	}
}

func TestJanitorStopsWhenTheContextIsCancelled(t *testing.T) {
	store := &fakeOpenLeases{leases: twoLeases()}
	releaser := &scriptedReleaser{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(releaser.called) != 0 {
		t.Fatal("nothing may be released after cancellation")
	}
}

// A lease the Control Plane numbered has no reservation to release: only its
// end is asked for, again on the next sweep if that failed.
func TestJanitorEndsAnOffChainLease(t *testing.T) {
	for _, endErr := range []error{nil, errors.New("node down")} {
		store := &fakeOpenLeases{leases: []workloadapi.OpenLease{{WorkloadID: "a", LeaseID: 7}}}
		releaser := &scriptedReleaser{endErr: endErr}
		if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(releaser.called) != 0 || len(releaser.ended) != 1 {
			t.Fatalf("released %v, ended %v", releaser.called, releaser.ended)
		}
		if marked := len(store.released) == 1; marked != (endErr == nil) {
			t.Fatalf("marked = %t with error %v", marked, endErr)
		}
	}
}

// A failed workload's lease stays open, and is looked at again until its term.
func TestJanitorLooksAgainAtALeaseThatIsKept(t *testing.T) {
	store := &fakeOpenLeases{leases: []workloadapi.OpenLease{{WorkloadID: "a", LeaseID: 7, KeepToTerm: true}}}
	releaser := &scriptedReleaser{end: blockchainbridge.LeaseKept}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(releaser.kept) != 1 || !releaser.kept[0] {
		t.Fatalf("kept = %v, want the store's word passed on", releaser.kept)
	}
	if len(store.released) != 0 || len(store.checked) != 1 {
		t.Fatalf("released = %v, checked = %v", store.released, store.checked)
	}
}
