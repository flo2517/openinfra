package tenantclient

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// The tenant's own stop (ADR-045 §5, ADR-043 K5): pallet-lease's
// request_completion, signed by the lease's consumer. The runtime pin
// (EnsureVersion) guards the indices below, exactly as for schedule_workload.
const (
	// LeasePalletIndex is pallet-lease's runtime pallet index (runtime 26).
	LeasePalletIndex = 12
	// RequestCompletionCallIndex is request_completion's call_index (2).
	RequestCompletionCallIndex = 2
	// LeaseStateCreated, LeaseStateActive and LeaseStateCompleted are LeaseState's
	// SCALE discriminants (Created, Active, Completed, Expired, Disputed).
	LeaseStateCreated   = 0
	LeaseStateActive    = 1
	LeaseStateCompleted = 2
	// DeploymentTimeoutBlocks is the runtime's DeploymentTimeout (blockchain/runtime):
	// a Created lease can only be abandoned this many blocks after it was scheduled.
	DeploymentTimeoutBlocks = 4096
)

// EncodeRequestCompletionCall encodes request_completion(lease_id):
// pallet index, call index, then the lease id as a little-endian u64.
func EncodeRequestCompletionCall(leaseID uint64) []byte {
	call := make([]byte, 0, 2+8)
	call = append(call, LeasePalletIndex, RequestCompletionCallIndex)
	return binary.LittleEndian.AppendUint64(call, leaseID)
}

// notStartedWait bounds how long a stop waits for a Created lease to become Active: its
// Agent may be a few seconds from starting it (image pull, restart) before any stop is refused.
const (
	notStartedWait = 60 * time.Second
	notStartedPoll = 2 * time.Second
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

// notStartedError says why a stop was refused: the lease is not started yet, the chain
// accepts a stop only on an Active lease, and only the permissionless abandon ends a
// lease that never started, after the deployment timeout since it was scheduled.
func notStartedError(leaseID uint64) error {
	return fmt.Errorf("lease %d has not started yet (still Created after %s): the tenant cannot stop it until it is Active (request_completion needs an Active lease). A lease that never starts can only be abandoned after the deployment timeout of %d blocks since it was scheduled (about %.1f hours at 3-second blocks). Keep the resource in state and destroy again then",
		leaseID, notStartedWait, DeploymentTimeoutBlocks, float64(DeploymentTimeoutBlocks)*3/3600)
}

// RequestCompletion signs and submits the tenant's stop for leaseID, then
// waits until the FINALIZED lease reads Completed. The chain is the evidence,
// never the relay's acknowledgement. A lease that is not Active is refused by
// the pallet (NotActive), which surfaces here as a submission or a timeout.
func (c *Client) RequestCompletion(ctx context.Context, leaseID uint64, wait time.Duration) error {
	if err := c.EnsureVersion(ctx); err != nil {
		return err
	}
	state, err := c.waitWhileNotStarted(ctx, leaseID)
	if err != nil {
		return err
	}
	if state == LeaseStateCreated {
		return notStartedError(leaseID)
	}
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	genesis, err := c.signingGenesis(ctx)
	if err != nil {
		return err
	}
	nonce, err := c.AccountNonce(ctx)
	if err != nil {
		return err
	}
	if _, err := c.SignAndSubmit(ctx, EncodeRequestCompletionCall(leaseID), nonce, version, genesis); err != nil {
		return fmt.Errorf("submit request_completion: %w", err)
	}
	if wait <= 0 {
		wait = 120 * time.Second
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
