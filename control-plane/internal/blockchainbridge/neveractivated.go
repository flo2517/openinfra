package blockchainbridge

import "context"

const (
	// scheduledLeaseFirstID is the first lease id the chain allocates to
	// scheduled leases (pallet-scheduling OnChainLeaseFirstID, 1 << 32). Lower
	// ids were created with create_lease and have no scheduling record.
	scheduledLeaseFirstID uint64 = 1 << 32
)

// CloseNeverActivatedLease handles a stopped lease that finalized storage still
// reads as Created. The workload is already stopped, so only the lease's
// capacity or escrow is left to close. It reports done once nothing more is
// needed. It never waits for the lease to activate.
//
//   - A plain lease (id below scheduledLeaseFirstID) cannot be activated at or
//     past its end, so it is done once the finalized head reaches that end.
//   - A scheduled lease with a deployment confirmation is the lease's own
//     capacity; nothing can release it before its end, so it is done once the
//     end has passed.
//   - Any other scheduled lease is released by ReleaseUnstartedLease: cancelled
//     once the cancel-fee window has passed when this Control Plane is the
//     consumer, abandoned after the deployment timeout otherwise.
//
// A lease that has meanwhile become Active or Completed is not closed here; the
// caller's EnsureLeaseCompleted decides on a later sweep.
func (r *Registrar) CloseNeverActivatedLease(ctx context.Context, leaseID uint64) (bool, error) {
	lease, found, err := r.finalizedLease(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if !found {
		return true, nil
	}
	if lease.State != leaseStateCreated {
		return false, nil
	}
	if leaseID < scheduledLeaseFirstID {
		return lease.FinalizedBlockNumber >= uint64(lease.End), nil
	}

	_, recordFound, confirmed, head, err := r.finalizedReleaseState(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if !recordFound {
		return true, nil
	}
	if confirmed {
		return head >= uint64(lease.End), nil
	}
	result, err := r.ReleaseUnstartedLease(ctx, leaseID)
	if err != nil {
		return false, err
	}
	switch result.Outcome {
	case ReleaseReleased, ReleaseAlreadyGone:
		return true, nil
	default:
		return false, nil
	}
}
