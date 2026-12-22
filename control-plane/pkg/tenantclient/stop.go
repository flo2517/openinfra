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
	// LeaseStateCompleted is LeaseState::Completed's SCALE discriminant.
	LeaseStateCompleted = 2
)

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
