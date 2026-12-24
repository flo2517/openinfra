package orchestrator

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
)

type fakeFailedLeases struct {
	leases   []workloadapi.FailedLease
	released []string
	checked  []string
	listErr  error
	markErr  error
}

func (f *fakeFailedLeases) ListFailedOnChainLeases(context.Context, int) ([]workloadapi.FailedLease, error) {
	return f.leases, f.listErr
}

func (f *fakeFailedLeases) MarkLeaseChecked(_ context.Context, workloadID string) error {
	f.checked = append(f.checked, workloadID)
	return nil
}

func (f *fakeFailedLeases) MarkLeaseReleased(_ context.Context, workloadID string) error {
	f.released = append(f.released, workloadID)
	return f.markErr
}

type scriptedReleaser struct {
	results map[uint64]blockchainbridge.ReleaseResult
	errs    map[uint64]error
	called  []uint64
}

func (s *scriptedReleaser) ReleaseUnstartedLease(_ context.Context, leaseID uint64) (blockchainbridge.ReleaseResult, error) {
	s.called = append(s.called, leaseID)
	return s.results[leaseID], s.errs[leaseID]
}

func twoLeases() []workloadapi.FailedLease {
	return []workloadapi.FailedLease{{WorkloadID: "a", LeaseID: 1<<32 + 1}, {WorkloadID: "b", LeaseID: 1<<32 + 2}}
}

// Every finished outcome marks the workload done; a lease that is not yet due
// is left for a later sweep (not marked).
func TestJanitorMarksFinishedOutcomesAndLeavesNotYetDueAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		outcome blockchainbridge.ReleaseOutcome
		marked  bool
	}{
		"released":     {blockchainbridge.ReleaseReleased, true},
		"already-gone": {blockchainbridge.ReleaseAlreadyGone, true},
		"confirmed":    {blockchainbridge.ReleaseDeploymentConfirmed, true},
		"not-yet-due":  {blockchainbridge.ReleaseNotYetDue, false},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeFailedLeases{leases: twoLeases()[:1]}
			releaser := &scriptedReleaser{results: map[uint64]blockchainbridge.ReleaseResult{1<<32 + 1: {Outcome: tc.outcome, BlocksRemaining: 10}}}
			if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := len(store.released) == 1; got != tc.marked {
				t.Fatalf("marked = %t, want %t", got, tc.marked)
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
	store := &fakeFailedLeases{leases: twoLeases()}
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
	store := &fakeFailedLeases{leases: twoLeases(), markErr: errors.New("db down")}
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
	store := &fakeFailedLeases{listErr: errors.New("db down")}
	if err := NewLeaseJanitor(store, &scriptedReleaser{}, 0).Sweep(context.Background()); err == nil {
		t.Fatal("a list failure must surface")
	}
}

func TestJanitorStopsWhenTheContextIsCancelled(t *testing.T) {
	store := &fakeFailedLeases{leases: twoLeases()}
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
