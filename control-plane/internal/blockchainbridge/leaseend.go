package blockchainbridge

import (
	"context"
	"fmt"
)

// LeaseEnd is what EndStoppedLease found or did.
type LeaseEnd int

const (
	// LeaseEnded: the lease is Completed in finalized storage.
	LeaseEnded LeaseEnd = iota + 1
	// LeaseNothingToEnd: no such lease, not the bridge's, never started, or
	// over already.
	LeaseNothingToEnd
	// LeaseHasEscrow: money rides on when this lease ends, so it is left to
	// its own term.
	LeaseHasEscrow
)

func (e LeaseEnd) String() string {
	switch e {
	case LeaseEnded:
		return "ended"
	case LeaseNothingToEnd:
		return "nothing-to-end"
	case LeaseHasEscrow:
		return "left-to-its-term"
	default:
		return fmt.Sprintf("unknown(%d)", int(e))
	}
}

// EndStoppedLease completes the lease of a workload that no longer runs. It
// never touches a lease with an escrow: what a provider may still charge, and
// when a payer may take the rest back, both count from the lease's end.
func (r *Registrar) EndStoppedLease(ctx context.Context, leaseID uint64) (LeaseEnd, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	lease, found, err := r.finalizedLeaseAt(ctx, head, leaseID)
	if err != nil {
		return 0, err
	}
	if !found || lease.Consumer != r.Account() || lease.State != leaseStateActive {
		return LeaseNothingToEnd, nil
	}
	_, funded, err := r.rpc.Storage(ctx, escrowStorageKey(leaseID), head)
	if err != nil {
		return 0, err
	}
	if funded {
		return LeaseHasEscrow, nil
	}
	if _, err := r.EnsureLeaseCompleted(ctx, leaseID); err != nil {
		return 0, err
	}
	return LeaseEnded, nil
}
