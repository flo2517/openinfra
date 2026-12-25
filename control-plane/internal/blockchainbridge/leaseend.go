package blockchainbridge

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"strconv"
)

// scheduledLeaseFirstID is the first lease id the chain allocates to scheduled
// leases (pallet-scheduling OnChainLeaseFirstID, 1 << 32). Lower ids were
// created with create_lease and have no scheduling record.
const scheduledLeaseFirstID uint64 = 1 << 32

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
	// LeaseWaitsForEnd: the lease is still Created and its end has not come in
	// finalized storage; it stays open, and a late activation is completed by a
	// later sweep.
	LeaseWaitsForEnd
	// LeaseKept: the workload failed and nobody asked for its stop. The Agent
	// keeps its volumes while the lease runs, and may start it again.
	LeaseKept
)

func (e LeaseEnd) String() string {
	switch e {
	case LeaseEnded:
		return "ended"
	case LeaseNothingToEnd:
		return "nothing-to-end"
	case LeaseHasEscrow:
		return "left-to-its-term"
	case LeaseWaitsForEnd:
		return "waits-for-end"
	case LeaseKept:
		return "kept"
	default:
		return fmt.Sprintf("unknown(%d)", int(e))
	}
}

// EndStoppedLease completes the lease of a workload that no longer runs. It
// never touches a started lease with an escrow: what a provider may still
// charge, and when a payer may take the rest back, both count from the lease's
// end. A lease that never started has nothing to charge: closing it gives the
// escrow back whole.
//
// Ending a lease makes its Agent delete the workload's volumes. With
// keepToTerm, a lease whose term is not over is left alone. A lease whose
// resource hash is not resourceHash is not the workload's, and is left alone
// too: a database restored from a backup must not end a lease it has no record
// of.
func (r *Registrar) EndStoppedLease(ctx context.Context, leaseID uint64, resourceHash [32]byte, keepToTerm bool) (LeaseEnd, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	lease, found, err := r.finalizedLeaseAt(ctx, head, leaseID)
	if err != nil {
		return 0, err
	}
	if !found || lease.Consumer != r.Account() {
		return LeaseNothingToEnd, nil
	}
	if lease.ResourceHash != resourceHash {
		slog.Warn("the lease under an ended workload's id is another workload's; left as it is", "lease_id", leaseID)
		return LeaseNothingToEnd, nil
	}
	if lease.State == leaseStateCreated {
		return r.endUnactivatedLease(ctx, leaseID, lease, keepToTerm)
	}
	if lease.State != leaseStateActive {
		return LeaseNothingToEnd, nil
	}
	_, funded, err := r.rpc.Storage(ctx, escrowStorageKey(leaseID), head)
	if err != nil {
		return 0, err
	}
	if funded {
		return LeaseHasEscrow, nil
	}
	if keepToTerm && lease.FinalizedBlockNumber < uint64(lease.End) {
		return LeaseKept, nil
	}
	if _, err := r.EnsureLeaseCompleted(ctx, leaseID, resourceHash); err != nil {
		return 0, err
	}
	return LeaseEnded, nil
}

// endUnactivatedLease handles a lease the chain still reads as Created. It can
// no longer be activated at or past its end, so it is done once the finalized
// head reaches that end. Before that, a lease of create_lease is closed
// (ADR-045 Amendment 11): its end moves to that block, which a later sweep
// reads. With keepToTerm it waits instead. A scheduled lease whose record is gone is already released, and a
// confirmed one is left to its end.
func (r *Registrar) endUnactivatedLease(ctx context.Context, leaseID uint64, lease FinalizedLease, keepToTerm bool) (LeaseEnd, error) {
	if leaseID < scheduledLeaseFirstID {
		if lease.FinalizedBlockNumber >= uint64(lease.End) {
			return LeaseNothingToEnd, nil
		}
		if !keepToTerm {
			if err := r.closeUnstartedLease(ctx, leaseID); err != nil {
				return 0, err
			}
		}
		return LeaseWaitsForEnd, nil
	}
	_, recordFound, confirmed, _, err := r.finalizedReleaseState(ctx, leaseID)
	if err != nil {
		return 0, err
	}
	if !recordFound {
		return LeaseNothingToEnd, nil
	}
	if confirmed && lease.FinalizedBlockNumber >= uint64(lease.End) {
		return LeaseNothingToEnd, nil
	}
	return LeaseWaitsForEnd, nil
}

// closeUnstartedLease submits close_unstarted_lease and does not wait for its
// finality. A submission that can still be included is not signed twice. The
// chain refuses the call if the provider activated the lease in between.
func (r *Registrar) closeUnstartedLease(ctx context.Context, leaseID uint64) error {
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
		return err
	}
	call := binary.LittleEndian.AppendUint64([]byte{leasePalletIndex, closeUnstartedLeaseCallIndex}, leaseID)
	if _, err := r.submitOnce(ctx, "close-unstarted:"+strconv.FormatUint(leaseID, 10), call, version, genesis); err != nil {
		return fmt.Errorf("submit close_unstarted_lease: %w", err)
	}
	return nil
}
