package blockchainbridge

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"
)

const (
	// cancelUnstartedLeaseCallIndex is cancel_unstarted_lease's EXPLICIT call
	// index: #[pallet::call_index(6)] (blockchain/pallets/scheduling/src/lib.rs).
	cancelUnstartedLeaseCallIndex = 6

	// scheduledLeaseFirstID is the first lease id the chain allocates to
	// scheduled leases (pallet-scheduling OnChainLeaseFirstID, 1 << 32). Lower
	// ids were created with create_lease and have no scheduling record.
	scheduledLeaseFirstID uint64 = 1 << 32
)

// CloseNeverActivatedLease handles a stopped lease that finalized storage still
// reads as Created: the workload is already stopped, so only the lease's
// remaining capacity or escrow is left to close. It reports done once nothing
// more is needed. It never waits for the lease to activate.
//
//   - A plain lease (id below scheduledLeaseFirstID) cannot be activated at or
//     past its end, so it is done once the finalized head reaches that end.
//   - A scheduled lease whose consumer is this Control Plane is cancelled with
//     cancel_unstarted_lease; it is done once the scheduling record is gone.
//   - A scheduled lease with another consumer is released with
//     abandon_unstarted_lease (ReleaseUnstartedLease), once its timeout passed.
//
// A lease that has meanwhile become Active or Completed is not closed here; the
// caller's EnsureLeaseCompleted handles it on a later sweep.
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

	_, recordFound, confirmed, _, err := r.finalizedReleaseState(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if !recordFound {
		return true, nil
	}
	if confirmed {
		// A deployment was confirmed: the capacity is the lease's own to use. Not ours to cancel.
		return false, nil
	}
	if lease.Consumer == r.PublicKey() {
		if err := r.cancelUnstartedLease(ctx, leaseID); err != nil {
			return false, err
		}
		return true, nil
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

// cancelUnstartedLease submits cancel_unstarted_lease for a lease this Control
// Plane is the consumer of, and returns once the scheduling record is gone from
// finalized storage. The chain burns the base deposit when the cancel comes
// before the cancel-fee window; that is the chain's rule, not a choice made here.
func (r *Registrar) cancelUnstartedLease(ctx context.Context, leaseID uint64) error {
	if err := r.lock(ctx); err != nil {
		return err
	}
	defer r.mu.Unlock()

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return fmt.Errorf("decode genesis hash: %w", err)
	}
	nonce, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return err
	}
	call := []byte{schedulingPalletIndex, cancelUnstartedLeaseCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	if _, err := r.submitSigned(ctx, call, nonce, version, genesis); err != nil {
		return fmt.Errorf("submit cancel_unstarted_lease: %w", err)
	}

	for {
		_, stillThere, _, _, err := r.finalizedReleaseState(ctx, leaseID)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("%w: %v", ErrReleaseNotFinalized, ctx.Err())
			}
			return err
		}
		if !stillThere {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %v", ErrReleaseNotFinalized, ctx.Err())
		case <-time.After(r.pollInterval):
		}
	}
}
