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

// deferredStopStore is a janitor store whose deferred stops are given.
type deferredStopStore struct {
	fakeFailedLeases
	deferred []workloadapi.FailedLease
}

func (s *deferredStopStore) ListDeferredStopLeases(context.Context, int) ([]workloadapi.FailedLease, error) {
	return s.deferred, nil
}

// completionReleaser answers EnsureLeaseCompleted with the given error.
type completionReleaser struct {
	err    error
	called []uint64
}

func (*completionReleaser) ReleaseUnstartedLease(context.Context, uint64) (blockchainbridge.ReleaseResult, error) {
	return blockchainbridge.ReleaseResult{}, nil
}

func (c *completionReleaser) EnsureLeaseCompleted(_ context.Context, leaseID uint64) (blockchainbridge.FinalizedLease, error) {
	c.called = append(c.called, leaseID)
	return blockchainbridge.FinalizedLease{}, c.err
}

// A deferred lease the chain still reads as Created stays open for a later sweep.
func TestADeferredStopLeaseStaysOpenWhileTheChainReadsItCreated(t *testing.T) {
	store := &deferredStopStore{deferred: []workloadapi.FailedLease{{WorkloadID: "w", LeaseID: 1<<32 + 9}}}
	releaser := &completionReleaser{err: blockchainbridge.ErrLeaseNotActivated}
	if err := NewLeaseJanitor(store, releaser, 0).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(releaser.called) != 1 {
		t.Fatalf("the janitor should have tried the lease once, tried %d", len(releaser.called))
	}
	if len(store.released) != 0 {
		t.Fatalf("a lease still Created must not be marked released: %v", store.released)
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
