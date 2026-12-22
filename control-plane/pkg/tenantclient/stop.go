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

// checkStoppable refuses a stop the chain would refuse anyway. request_completion
// accepts only an Active lease; a Created lease was never activated by its Agent, and
// the only end for it is the permissionless abandon, which waits out the deployment
// timeout. Failing here says so at once, instead of a wait that times out.
func checkStoppable(leaseID uint64, state byte) error {
	if state != LeaseStateCreated {
		return nil
	}
	return fmt.Errorf("lease %d is still Created: its Agent never activated it, and the tenant cannot stop it (request_completion needs an Active lease). It can only be abandoned after the deployment timeout of %d blocks since it was scheduled (about %.1f hours at 3-second blocks). Keep the resource in state and destroy again then",
		leaseID, DeploymentTimeoutBlocks, float64(DeploymentTimeoutBlocks)*3/3600)
}

// EncodeRequestCompletionCall encodes request_completion(lease_id):
// pallet index, call index, then the lease id as a little-endian u64.
func EncodeRequestCompletionCall(leaseID uint64) []byte {
	call := make([]byte, 0, 2+8)
	call = append(call, LeasePalletIndex, RequestCompletionCallIndex)
	return binary.LittleEndian.AppendUint64(call, leaseID)
}

// RequestCompletion signs and submits the tenant's stop for leaseID, then
// waits until the FINALIZED lease reads Completed. The chain is the evidence,
// never the relay's acknowledgement. A lease that is not Active is refused by
// the pallet (NotActive), which surfaces here as a submission or a timeout.
func (c *Client) RequestCompletion(ctx context.Context, leaseID uint64, wait time.Duration) error {
	if err := c.EnsureVersion(ctx); err != nil {
		return err
	}
	lease, found, err := c.Lease(ctx, leaseID)
	if err != nil {
		return err
	}
	if found {
		if err := checkStoppable(leaseID, lease.State); err != nil {
			return err
		}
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
