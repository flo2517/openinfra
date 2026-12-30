package blockchainbridge

import (
	"context"
	"encoding/binary"
)

// UnstartedLeaseState is what a customer's tool needs to abandon an unstarted lease, read at the
// finalized head. Found is false when the scheduling record is gone (released, or never scheduled).
type UnstartedLeaseState struct {
	Found       bool
	Confirmed   bool
	Head        uint64
	ScheduledAt uint64
	Provider    [32]byte
}

// ReadUnstartedLease reads the scheduling record and the deploy-confirmation marker at one finalized
// head. It changes nothing.
func ReadUnstartedLease(ctx context.Context, rpc *RPCClient, leaseID uint64) (UnstartedLeaseState, error) {
	r := &Registrar{rpc: rpc}
	record, found, confirmed, head, err := r.finalizedReleaseState(ctx, leaseID)
	if err != nil {
		return UnstartedLeaseState{}, err
	}
	return UnstartedLeaseState{
		Found:       found,
		Confirmed:   confirmed,
		Head:        head,
		ScheduledAt: uint64(record.scheduledAt),
		Provider:    record.provider,
	}, nil
}

// UnstartedAbandonBlock is the first block at which abandon_unstarted_lease is allowed: the
// scheduling block plus the deployment timeout.
func UnstartedAbandonBlock(state UnstartedLeaseState) uint64 {
	return state.ScheduledAt + deploymentTimeoutBlocks
}

// EncodeAbandonUnstartedCall encodes scheduling's abandon_unstarted_lease for a lease. Anyone may
// sign it; the chain refuses it before the timeout and after the deployment is confirmed.
func EncodeAbandonUnstartedCall(leaseID uint64) []byte {
	call := []byte{schedulingPalletIndex, abandonUnstartedLeaseCallIndex}
	return binary.LittleEndian.AppendUint64(call, leaseID)
}

// UnstartedStopFreeBlock is the first block from which a customer's stop returns the deposit and the
// escrow together, burning nothing: the scheduling block plus the cancel fee window.
func UnstartedStopFreeBlock(state UnstartedLeaseState) uint64 {
	return state.ScheduledAt + cancelFeeWindowBlocks
}
