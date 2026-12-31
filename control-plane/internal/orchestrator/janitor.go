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
// It also ends the lease of a workload whose end the Agent announced in a
// heartbeat. A stop the tenant asked for goes through the worker, which ends
// the lease itself; without this sweep the other one would stay Active, with
// its capacity, until its term. A lease with an escrow is left to its term. So
// is the lease of a workload that failed, unless the tenant asked for its stop:
// ending it would delete the tenant's volumes.
//
// An order can also get its lease after its workload ended: a stop that arrives
// while the order is under way, or the last retry. The sweep first looks these
// orders up on the chain and records the lease it finds, which is then given
// back like the others.
//
// Releasing is not privileged -- any account can call abandon -- so the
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

// OpenLeaseStore is the janitor's view of the workload store.
type OpenLeaseStore interface {
	ListOpenLeases(ctx context.Context, limit int) ([]workloadapi.OpenLease, error)
	MarkLeaseReleased(ctx context.Context, workloadID string) error
	// MarkLeaseChecked records that a sweep looked at the lease without finishing with it, so the
	// next sweep starts with the leases checked longest ago.
	MarkLeaseChecked(ctx context.Context, workloadID string) error
	// ListUnresolvedOrders lists ended workloads whose order was sent to the chain and has no
	// lease recorded. RecordLateLease and MarkOrderExpiry write what the chain says of one.
	ListUnresolvedOrders(ctx context.Context, limit int) ([]workloadapi.UnresolvedOrder, error)
	RecordLateLease(ctx context.Context, workloadID, providerID string, leaseID uint64, resourceHash [32]byte) error
	MarkOrderExpiry(ctx context.Context, workloadID string, block uint64) error
}

// LeaseReleaser is the janitor's view of the bridge.
type LeaseReleaser interface {
	ReleaseUnstartedLease(ctx context.Context, leaseID uint64) (blockchainbridge.ReleaseResult, error)
	EndStoppedLease(ctx context.Context, leaseID uint64, resourceHash [32]byte, keepToTerm bool) (blockchainbridge.LeaseEnd, error)
	LookupOrder(ctx context.Context, workloadIDHash [32]byte) (blockchainbridge.OrderLookup, error)
}

const (
	// janitorBatch bounds the leases handled per sweep: each release may
	// submit an extrinsic and wait for finality, so a backlog drains over
	// several sweeps rather than holding the bridge for minutes.
	janitorBatch = 20
	// janitorReleaseTimeout bounds one release (submit + finalization).
	janitorReleaseTimeout = 45 * time.Second
	// orderSendLimit is longer than a scheduling step can still be signing: the step stops at
	// onChainScheduleTimeout.
	orderSendLimit = onChainScheduleTimeout + 15*time.Second
	// DefaultJanitorInterval is the sweep cadence. The deployment timeout is
	// hours, so a minute is generous and keeps a freshly due lease from
	// waiting long.
	DefaultJanitorInterval = time.Minute
)

// LeaseJanitor ends on chain what workloads that no longer run left open.
type LeaseJanitor struct {
	store    OpenLeaseStore
	releaser LeaseReleaser
	interval time.Duration
}

// NewLeaseJanitor builds a janitor; a non-positive interval uses
// DefaultJanitorInterval.
func NewLeaseJanitor(store OpenLeaseStore, releaser LeaseReleaser, interval time.Duration) *LeaseJanitor {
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
	if err := j.resolveOrders(ctx); err != nil {
		return err
	}
	leases, err := j.store.ListOpenLeases(ctx, janitorBatch)
	if err != nil {
		return err
	}
	for _, lease := range leases {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		outcome, done, err := j.close(ctx, lease)
		if err != nil {
			slog.Warn("on-chain lease release failed; will retry on a later sweep", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", err)
			j.markChecked(ctx, lease.WorkloadID)
			continue
		}
		if !done {
			j.markChecked(ctx, lease.WorkloadID)
			continue
		}
		slog.Info("on-chain lease handled", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "outcome", outcome)
		if err := j.store.MarkLeaseReleased(ctx, lease.WorkloadID); err != nil {
			slog.Error("could not record the lease release; it will be re-checked", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "error", err)
		}
	}
	return nil
}

// resolveOrders finds out what became of the orders whose workload ended before their lease was recorded.
func (j *LeaseJanitor) resolveOrders(ctx context.Context) error {
	orders, err := j.store.ListUnresolvedOrders(ctx, janitorBatch)
	if err != nil {
		return err
	}
	for _, order := range orders {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := j.resolveOrder(ctx, order); err != nil {
			slog.Warn("an order's lease could not be looked up; will retry on a later sweep", "workload_id", order.WorkloadID, "error", err)
			j.markChecked(ctx, order.WorkloadID)
		}
	}
	return nil
}

func (j *LeaseJanitor) resolveOrder(ctx context.Context, order workloadapi.UnresolvedOrder) error {
	hash := canonicalResourceHash(order.Definition, order.Image)
	lookupCtx, cancel := context.WithTimeout(ctx, janitorReleaseTimeout)
	defer cancel()
	found, err := j.releaser.LookupOrder(lookupCtx, hash)
	if err != nil {
		return err
	}
	switch {
	case found.Found:
		slog.Info("an ended workload's order has a lease; it will be given back", "workload_id", order.WorkloadID, "lease_id", found.LeaseID)
		return j.store.RecordLateLease(ctx, order.WorkloadID, providerIDFromAccount(found.Provider), found.LeaseID, hash)
	case order.SentFor < orderSendLimit:
		// Its step may still be signing.
		j.markChecked(ctx, order.WorkloadID)
		return nil
	case order.ExpiresAfter == nil:
		// Nothing more is signed for this order, so every transaction that carries it was signed at
		// this finalized block or an earlier one. Its life is counted in blocks: a chain that stands
		// still does not end it.
		return j.store.MarkOrderExpiry(ctx, order.WorkloadID, found.FinalizedBlock)
	case found.FinalizedBlock <= *order.ExpiresAfter+blockchainbridge.OrderLifeBlocks:
		j.markChecked(ctx, order.WorkloadID)
		return nil
	default:
		slog.Info("an ended workload's order got no lease and can no longer get one", "workload_id", order.WorkloadID)
		return j.store.MarkLeaseReleased(ctx, order.WorkloadID)
	}
}

// close does what one lease still needs. Only a lease the chain itself
// allocated holds a reservation that can be released before it starts.
func (j *LeaseJanitor) close(ctx context.Context, lease workloadapi.OpenLease) (outcome string, done bool, err error) {
	if lease.LeaseID >= workloadapi.OnChainLeaseFirstID {
		releaseCtx, cancel := context.WithTimeout(ctx, janitorReleaseTimeout)
		result, err := j.releaser.ReleaseUnstartedLease(releaseCtx, lease.LeaseID)
		cancel()
		if err != nil {
			return "", false, err
		}
		switch result.Outcome {
		case blockchainbridge.ReleaseNotYetDue:
			slog.Debug("on-chain lease not yet releasable", "workload_id", lease.WorkloadID, "lease_id", lease.LeaseID, "blocks_remaining", result.BlocksRemaining)
			return "", false, nil
		case blockchainbridge.ReleaseReleased:
			return result.Outcome.String(), true, nil
		}
	}
	endCtx, cancel := context.WithTimeout(ctx, janitorReleaseTimeout)
	defer cancel()
	end, endErr := j.releaser.EndStoppedLease(endCtx, lease.LeaseID, lease.ResourceHash, lease.KeepToTerm)
	if endErr != nil {
		return "", false, endErr
	}
	// A lease kept to its term, or one that can still be activated, stays open.
	done = end != blockchainbridge.LeaseKept && end != blockchainbridge.LeaseWaitsForEnd
	return end.String(), done, nil
}
