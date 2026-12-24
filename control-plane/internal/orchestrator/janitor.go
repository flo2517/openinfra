package orchestrator

// ADR-038 §2 / issue #50 (acceptance test 5): a workload that ends FAILED
// after the chain reserved capacity for it must give that capacity back.
//
// schedule_workload commits the reservation atomically with the lease, but
// nothing on-chain releases it for a workload that never deploys until
// someone calls the PERMISSIONLESS abandon_unstarted_lease -- allowed only
// DeploymentTimeout blocks (4096, ~3.4 h) after scheduling, and only if no
// deployment was ever confirmed. The retry cap ends a doomed workload long
// before that (~30 min), so the release cannot happen in the failing step: a
// small periodic janitor sweeps the FAILED rows instead.
//
// Nothing here is privileged -- any account can call abandon -- so the
// janitor is a convenience of this Control Plane, not an authority; a third
// party (or the provider's own Agent, ADR-044) releasing first just makes
// the sweep find the record already gone.

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
)

// FailedLeaseStore is the janitor's view of the workload store.
type FailedLeaseStore interface {
	ListFailedOnChainLeases(ctx context.Context, limit int) ([]workloadapi.FailedLease, error)
	MarkLeaseReleased(ctx context.Context, workloadID string) error
	// ListDeferredStopLeases lists STOPPED workloads whose stop found the lease
	// Created; their leases are completed once the chain allows it.
	ListDeferredStopLeases(ctx context.Context, limit int) ([]workloadapi.FailedLease, error)
	// MarkLeaseChecked records that a sweep looked at the lease without finishing with it, so the
	// next sweep starts with the leases checked longest ago.
	MarkLeaseChecked(ctx context.Context, workloadID string) error
}

// LeaseReleaser is the janitor's view of the bridge.
type LeaseReleaser interface {
	ReleaseUnstartedLease(ctx context.Context, leaseID uint64) (blockchainbridge.ReleaseResult, error)
	EnsureLeaseCompleted(ctx context.Context, leaseID uint64) (blockchainbridge.FinalizedLease, error)
	// CloseNeverActivatedLease closes a stopped lease that the chain still reads as
	// Created, and reports done once nothing more is needed (see blockchainbridge).
	CloseNeverActivatedLease(ctx context.Context, leaseID uint64) (bool, error)
}

const (
	// janitorBatch bounds the leases handled per sweep: each release may
	// submit an extrinsic and wait for finality, so a backlog drains over
	// several sweeps rather than holding the bridge for minutes.
	janitorBatch = 20
	// janitorReleaseTimeout bounds one release (submit + finalization).
	janitorReleaseTimeout = 45 * time.Second
	// DefaultJanitorInterval is the sweep cadence. The deployment timeout is
	// hours, so a minute is generous and keeps a freshly due lease from
	// waiting long.
	DefaultJanitorInterval = time.Minute
)

// LeaseJanitor releases the on-chain capacity of FAILED workloads.
type LeaseJanitor struct {
	store    FailedLeaseStore
	releaser LeaseReleaser
	interval time.Duration
}

// NewLeaseJanitor builds a janitor; a non-positive interval uses
// DefaultJanitorInterval.
func NewLeaseJanitor(store FailedLeaseStore, releaser LeaseReleaser, interval time.Duration) *LeaseJanitor {
	if interval <= 0 {
		interval = DefaultJanitorInterval
	}
	return &LeaseJanitor{store: store, releaser: releaser, interval: interval}
}

// Run sweeps until ctx is done.
func (j *LeaseJanitor) Run(ctx context.Context) {
	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()
	for {
		if err := j.Sweep(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("lease janitor sweep failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (j *LeaseJanitor) markChecked(ctx context.Context, workloadID string) {
	if err := j.store.MarkLeaseChecked(ctx, workloadID); err != nil {
		slog.Warn("could not record the lease check; the order of the next sweep is unchanged", "workload_id", workloadID, "error", err)
	}
}

// Sweep handles one batch. A lease that is not yet due, or whose release did
// not finalize, is left for a later sweep; only a finished outcome
// (released, already gone, deployment confirmed) marks the workload done.
// One lease's failure never blocks the rest of the batch.
func (j *LeaseJanitor) Sweep(ctx context.Context) error {
	leases, err := j.store.ListFailedOnChainLeases(ctx, janitorBatch)
	if err != nil {
		return err
	}
	for _, lease := range leases {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		releaseCtx, cancel := context.WithTimeout(ctx, janitorReleaseTimeout)
		result, err := j.releaser.ReleaseUnstartedLease(releaseCtx, lease.LeaseID)
		cancel()
		if err != nil {
			slog.Warn("on-chain lease release failed; will retry on a later sweep", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", err)
			j.markChecked(ctx, lease.WorkloadID)
			continue
		}
		if !result.Outcome.Done() {
			slog.Debug("on-chain lease not yet releasable", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "blocks_remaining", result.BlocksRemaining)
			j.markChecked(ctx, lease.WorkloadID)
			continue
		}
		slog.Info("on-chain lease handled", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "outcome", result.Outcome.String())
		if err := j.store.MarkLeaseReleased(ctx, lease.WorkloadID); err != nil {
			slog.Error("could not record the lease release; it will be re-checked", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", err)
		}
	}
	return j.sweepDeferredStops(ctx)
}

// sweepDeferredStops closes the leases of workloads whose stop ended them STOPPED
// while the chain still read the lease as Created. The container was already
// stopped, so this only closes the lease. It runs here, in the background, and
// never holds the workload in STOPPING. A lease the chain still reads as Created
// stays on the list for a later sweep.
func (j *LeaseJanitor) sweepDeferredStops(ctx context.Context) error {
	leases, err := j.store.ListDeferredStopLeases(ctx, janitorBatch)
	if err != nil {
		return err
	}
	for _, lease := range leases {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		completeCtx, cancel := context.WithTimeout(ctx, janitorReleaseTimeout)
		_, err := j.releaser.EnsureLeaseCompleted(completeCtx, lease.LeaseID)
		cancel()
		if err != nil {
			if errors.Is(err, blockchainbridge.ErrLeaseNotActivated) {
				closeCtx, closeCancel := context.WithTimeout(ctx, janitorReleaseTimeout)
				done, closeErr := j.releaser.CloseNeverActivatedLease(closeCtx, lease.LeaseID)
				closeCancel()
				switch {
				case closeErr != nil:
					slog.Warn("stopped lease could not be closed; will retry", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", closeErr)
				case done:
					slog.Info("stopped lease closed without activation", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID)
					if markErr := j.store.MarkLeaseReleased(ctx, lease.WorkloadID); markErr != nil {
						slog.Error("could not record the closed lease; it will be re-checked", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", markErr)
					}
					continue
				default:
					slog.Debug("stopped lease still open on chain; will retry", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID)
				}
			} else {
				slog.Warn("stopped lease could not be completed; will retry", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", err)
			}
			if markErr := j.store.MarkLeaseChecked(ctx, lease.WorkloadID); markErr != nil {
				slog.Error("could not record the lease check", "workload_id", lease.WorkloadID, "error", markErr)
			}
			continue
		}
		slog.Info("stopped lease completed", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID)
		if err := j.store.MarkLeaseReleased(ctx, lease.WorkloadID); err != nil {
			slog.Error("could not record the stopped lease's completion; it will be re-checked", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", err)
		}
	}
	return nil
}
