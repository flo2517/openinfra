package tenantclient

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The tenant's own stop, signed by the lease's consumer: pallet-lease's
// request_completion for a started lease (ADR-045 §5, ADR-043 K5), and
// pallet-scheduling's cancel_unstarted_lease for one that never started
// (ADR-045 Amendment 7). The runtime pin
// (EnsureVersion) guards the indices below, exactly as for schedule_workload.
const (
	// LeasePalletIndex is pallet-lease's runtime pallet index (runtime 26).
	LeasePalletIndex = 12
	// RequestCompletionCallIndex is request_completion's call_index (2).
	RequestCompletionCallIndex = 2
	// CancelUnstartedLeaseCallIndex is pallet-scheduling's cancel_unstarted_lease.
	CancelUnstartedLeaseCallIndex = 6
	// LeaseStateCreated, LeaseStateActive, LeaseStateCompleted and LeaseStateExpired are LeaseState's
	// SCALE discriminants (Created, Active, Completed, Expired, Disputed).
	LeaseStateCreated   = 0
	LeaseStateActive    = 1
	LeaseStateCompleted = 2
	LeaseStateExpired   = 3
	// CancelFeeWindowBlocks is the runtime's CancelFeeWindow: a cancel this soon
	// after scheduling burns the base scheduling deposit.
	CancelFeeWindowBlocks = 200
	// CancelFeeUnits is what such a cancel burns: the runtime's SchedulingDeposit.
	CancelFeeUnits = 10
)

// EncodeCancelUnstartedLeaseCall encodes cancel_unstarted_lease(lease_id).
func EncodeCancelUnstartedLeaseCall(leaseID uint64) []byte {
	call := make([]byte, 0, 2+8)
	call = append(call, SchedulingPalletIndex, CancelUnstartedLeaseCallIndex)
	return binary.LittleEndian.AppendUint64(call, leaseID)
}

// EncodeRequestCompletionCall encodes request_completion(lease_id):
// pallet index, call index, then the lease id as a little-endian u64.
func EncodeRequestCompletionCall(leaseID uint64) []byte {
	call := make([]byte, 0, 2+8)
	call = append(call, LeasePalletIndex, RequestCompletionCallIndex)
	return binary.LittleEndian.AppendUint64(call, leaseID)
}

// notStartedWait bounds how long a stop waits for a Created lease to become Active: its
// Agent may be a few seconds from starting it (image pull, restart), and a cancel costs
// part of the deposit inside CancelFeeWindowBlocks.
var (
	notStartedWait = 60 * time.Second
	notStartedPoll = 2 * time.Second
)

// StopOutcome says how a stop ended the lease.
type StopOutcome int

const (
	// StopCompleted: the lease had started and the chain reads Completed.
	StopCompleted StopOutcome = iota
	// StopCancelled: the lease never started and was cancelled.
	StopCancelled
)

// waitWhileNotStarted polls the finalized lease while it reads Created, for at most
// notStartedWait. It returns the last state it saw.
func (c *Client) waitWhileNotStarted(ctx context.Context, leaseID uint64) (byte, error) {
	deadline := time.Now().Add(notStartedWait)
	for {
		lease, found, err := c.Lease(ctx, leaseID)
		if err != nil {
			return 0, err
		}
		if !found || lease.State != LeaseStateCreated || time.Now().After(deadline) {
			if !found {
				return 0, nil
			}
			return lease.State, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(notStartedPoll):
		}
	}
}

// CancelledUnstarted reports a lease that never started and is over: it still reads
// Created, its term has ended on the finalized head, and pallet-scheduling no longer
// holds a record for it (cancelled or abandoned).
func (c *Client) CancelledUnstarted(ctx context.Context, leaseID uint64) (bool, error) {
	lease, found, err := c.Lease(ctx, leaseID)
	if err != nil || !found || lease.State != LeaseStateCreated {
		return false, err
	}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return false, err
	}
	_, scheduled, err := c.rpc.Storage(ctx, blockchainbridge.ScheduledLeasesStorageKey(leaseID), head)
	if err != nil || scheduled {
		return false, err
	}
	header, err := c.rpc.HeaderAt(ctx, head)
	if err != nil {
		return false, err
	}
	number, err := strconv.ParseUint(trimHexPrefix(header.Number), 16, 64)
	if err != nil {
		return false, fmt.Errorf("tenantclient: the finalized header's number %q: %w", header.Number, err)
	}
	return uint64(lease.End) <= number, nil
}

// Stop ends leaseID with the tenant's own signed call and waits until the FINALIZED
// chain shows it: request_completion for an Active lease, cancel_unstarted_lease for
// one that is still Created after notStartedWait. A lease that starts while the
// cancel is in flight is then completed.
func (c *Client) Stop(ctx context.Context, leaseID uint64, wait time.Duration) (StopOutcome, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return 0, err
	}
	if wait <= 0 {
		wait = 120 * time.Second
	}
	state, err := c.waitWhileNotStarted(ctx, leaseID)
	if err != nil {
		return 0, err
	}
	if state == LeaseStateCreated {
		started, err := c.cancelUnstarted(ctx, leaseID, wait)
		if err != nil {
			return 0, err
		}
		if !started {
			return StopCancelled, nil
		}
	}
	return StopCompleted, c.requestCompletion(ctx, leaseID, wait)
}

// submitTenantCall signs and submits one encoded call with the tenant's key.
func (c *Client) submitTenantCall(ctx context.Context, call []byte) error {
	_, _, err := c.submitTenantCallTracked(ctx, call)
	return err
}

// submitTenantCallTracked is submitTenantCall that also returns the extrinsic's hash and the finalized
// block number before the submit, so a wait can read the chain's outcome of the extrinsic.
func (c *Client) submitTenantCallTracked(ctx context.Context, call []byte) (string, uint64, error) {
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return "", 0, err
	}
	genesis, err := c.signingGenesis(ctx)
	if err != nil {
		return "", 0, err
	}
	nonce, err := c.AccountNonce(ctx)
	if err != nil {
		return "", 0, err
	}
	startBlock, err := blockchainbridge.FinalizedEraAnchor(ctx, c.rpc)
	if err != nil {
		return "", 0, err
	}
	hash, err := c.SignAndSubmit(ctx, call, nonce, version, genesis)
	return hash, startBlock.Number, err
}

// cancelUnstarted cancels a Created lease. started is true when the lease became
// Active first, so the caller completes it instead.
func (c *Client) cancelUnstarted(ctx context.Context, leaseID uint64, wait time.Duration) (started bool, err error) {
	submitted, startBlock, err := c.submitTenantCallTracked(ctx, EncodeCancelUnstartedLeaseCall(leaseID))
	if err != nil {
		return false, fmt.Errorf("submit cancel_unstarted_lease: %w", err)
	}
	deadline := time.Now().Add(wait)
	for {
		lease, found, err := c.Lease(ctx, leaseID)
		if err != nil {
			return false, err
		}
		if found && lease.State == LeaseStateActive {
			return true, nil
		}
		cancelled, err := c.CancelledUnstarted(ctx, leaseID)
		if err != nil {
			return false, err
		}
		if cancelled {
			return false, nil
		}
		if time.Now().After(deadline) {
			if reason := c.refusalReason(ctx, submitted, startBlock); reason != "" {
				// Read the lease once more: it may have started or ended since the last read.
				if lease, found, err := c.Lease(ctx, leaseID); err != nil {
					return false, err
				} else if found && lease.State == LeaseStateActive {
					return true, nil
				}
				if cancelled, err := c.CancelledUnstarted(ctx, leaseID); err != nil || cancelled {
					return false, err
				}
				return false, errors.New(CancelRefusalMessage(leaseID, reason))
			}
			return false, fmt.Errorf("lease %d was not cancelled on the finalized head in time: the chain refuses the cancel if this key is not the lease's consumer or the provider has already confirmed the deployment, in which case stop again once the lease is Active", leaseID)
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// requestCompletion signs the tenant's stop for an Active lease, then waits until
// the FINALIZED lease reads Completed. The chain is the evidence, never the
// relay's acknowledgement. A lease that is not Active is refused by the pallet
// (NotActive), which surfaces here as a submission or a timeout.
func (c *Client) requestCompletion(ctx context.Context, leaseID uint64, wait time.Duration) error {
	if err := c.submitTenantCall(ctx, EncodeRequestCompletionCall(leaseID)); err != nil {
		return fmt.Errorf("submit request_completion: %w", err)
	}
	deadline := time.Now().Add(wait)
	for {
		lease, found, err := c.Lease(ctx, leaseID)
		if err != nil {
			return err
		}
		if found && lease.State == LeaseStateCompleted {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("lease " + fmt.Sprint(leaseID) + " did not reach Completed on the finalized head in time")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
