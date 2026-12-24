package orchestrator

import (
	"context"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
)

func (*fakeFailedLeases) ListDeferredStopLeases(context.Context, int) ([]workloadapi.FailedLease, error) {
	return nil, nil
}

func (*scriptedReleaser) EnsureLeaseCompleted(context.Context, uint64) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, nil
}

func (*scriptedReleaser) CloseNeverActivatedLease(context.Context, uint64) (bool, error) {
	return false, nil
}

// deferredStopStore is a janitor store whose deferred stops are given.
type deferredStopStore struct {
	fakeFailedLeases
	deferred []workloadapi.FailedLease
}

func (s *deferredStopStore) ListDeferredStopLeases(context.Context, int) ([]workloadapi.FailedLease, error) {
	return s.deferred, nil
}

// completionReleaser answers EnsureLeaseCompleted with the given error, and
// CloseNeverActivatedLease with the given answer.
type completionReleaser struct {
	err        error
	called     []uint64
	closeDone  bool
	closeErr   error
	closeCalls []uint64
}

func (c *completionReleaser) CloseNeverActivatedLease(_ context.Context, leaseID uint64) (bool, error) {
	c.closeCalls = append(c.closeCalls, leaseID)
	return c.closeDone, c.closeErr
}

func (*completionReleaser) ReleaseUnstartedLease(context.Context, uint64) (blockchainbridge.ReleaseResult, error) {
	return blockchainbridge.ReleaseResult{}, nil
}

func (c *completionReleaser) EnsureLeaseCompleted(_ context.Context, leaseID uint64) (blockchainbridge.FinalizedLease, error) {
	c.called = append(c.called, leaseID)
	return blockchainbridge.FinalizedLease{}, c.err
}

// A deferred lease the chain still reads as Created, and whose close is not
// done yet, stays open for a later sweep.
func TestADeferredStopLeaseStaysOpenWhileTheChainReadsItCreated(t *testing.T) {
	store := &deferredStopStore{deferred: []workloadapi.FailedLease{{WorkloadID: "w", LeaseID: 1<<32 + 9}}}
	releaser := &completionReleaser{err: blockchainbridge.ErrLeaseNotActivated, closeDone: false}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(releaser.called) != 1 || len(releaser.closeCalls) != 1 {
		t.Fatalf("the janitor should have tried the lease once: completed %d, closed %d", len(releaser.called), len(releaser.closeCalls))
	}
	if len(store.released) != 0 {
		t.Fatalf("a lease still open must not be marked released: %v", store.released)
	}
}

// A Created lease whose close is done (a plain lease past its end, or a
// scheduled lease whose cancel or abandon landed) is marked done.
func TestADeferredStopLeaseIsMarkedDoneWhenItsCloseIsDone(t *testing.T) {
	store := &deferredStopStore{deferred: []workloadapi.FailedLease{{WorkloadID: "w", LeaseID: 9}}}
	releaser := &completionReleaser{err: blockchainbridge.ErrLeaseNotActivated, closeDone: true}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.released) != 1 || store.released[0] != "w" {
		t.Fatalf("released = %v, want [w]", store.released)
	}
}

// A close that fails is not done: the lease is rotated and tried again.
func TestADeferredStopLeaseWhoseCloseFailsIsNotMarkedDone(t *testing.T) {
	store := &checkRecordingStore{deferredStopStore: deferredStopStore{deferred: []workloadapi.FailedLease{{WorkloadID: "w", LeaseID: 1<<32 + 9}}}}
	releaser := &completionReleaser{err: blockchainbridge.ErrLeaseNotActivated, closeErr: context.DeadlineExceeded}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.released) != 0 || len(store.checked) != 1 {
		t.Fatalf("released = %v, checked = %v; want nothing released and w checked", store.released, store.checked)
	}
}

// Once the chain completes the deferred lease, the janitor marks it done.
func TestADeferredStopLeaseIsMarkedDoneOnceItIsCompleted(t *testing.T) {
	store := &deferredStopStore{deferred: []workloadapi.FailedLease{{WorkloadID: "w", LeaseID: 1<<32 + 9}}}
	releaser := &completionReleaser{}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.released) != 1 || store.released[0] != "w" {
		t.Fatalf("released = %v, want [w]", store.released)
	}
}

// checkRecordingStore records which deferred leases a sweep looked at without finishing.
type checkRecordingStore struct {
	deferredStopStore
	checked []string
}

func (c *checkRecordingStore) MarkLeaseChecked(_ context.Context, workloadID string) error {
	c.checked = append(c.checked, workloadID)
	return nil
}

// A deferred lease that is not finished is marked checked, so the next sweep
// reads the others first instead of the same oldest rows.
func TestAnUnfinishedDeferredStopLeaseIsMarkedCheckedForRotation(t *testing.T) {
	store := &checkRecordingStore{deferredStopStore: deferredStopStore{deferred: []workloadapi.FailedLease{{WorkloadID: "w", LeaseID: 1<<32 + 9}}}}
	releaser := &completionReleaser{err: blockchainbridge.ErrLeaseNotActivated, closeDone: false}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.checked) != 1 || store.checked[0] != "w" {
		t.Fatalf("checked = %v, want [w]", store.checked)
	}
}
