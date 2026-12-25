package blockchainbridge

import (
	"context"
	"encoding/binary"
)

// escrowRefundWindowBlocks mirrors pallet-escrow's RefundWindow, which the runtime sets to
// EscrowRefundWindow = DAYS = 24 * HOURS. At the 3 s block time that is 28800 blocks.
// TestRefundWindowMatchesTheRuntimeDay fails if BlockSeconds changes.
const escrowRefundWindowBlocks uint64 = 28800

// refundEscrowCallIndex is pallet-escrow's refund_escrow call index (call_index(2)).
const refundEscrowCallIndex byte = 2

// EscrowRefundState is what a tenant's tool needs to claim an escrow back, read at the finalized
// head. Found is false when the lease has no escrow record.
type EscrowRefundState struct {
	Found          bool
	State          string
	Head           uint64
	FundedAt       uint64
	LastStreamedAt *uint64
}

// ReadEscrowRefund reads the escrow record and the head it is read at. It changes nothing.
func ReadEscrowRefund(ctx context.Context, rpc *RPCClient, leaseID uint64) (EscrowRefundState, error) {
	escrow, found, err := FinalizedEscrowAt(ctx, rpc, leaseID)
	if err != nil {
		return EscrowRefundState{}, err
	}
	state := EscrowRefundState{Found: found}
	if !found {
		return state, nil
	}
	headHash, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return EscrowRefundState{}, err
	}
	header, err := rpc.HeaderAt(ctx, headHash)
	if err != nil {
		return EscrowRefundState{}, err
	}
	head, err := header.BlockNumber()
	if err != nil {
		return EscrowRefundState{}, err
	}
	state.State = escrow.stateName()
	state.Head = head
	state.FundedAt = uint64(escrow.FundedAt)
	if escrow.LastStreamedAt != nil {
		streamed := uint64(*escrow.LastStreamedAt)
		state.LastStreamedAt = &streamed
	}
	return state, nil
}

// EscrowRefundUnlockBlock is the first block at which refund_escrow may be signed, as an estimate:
// the chain counts the window from the last streamed block, or from funding when nothing has
// streamed, and it does not add back blocks the escrow spent paused. A later call is still
// refused by the chain, which costs the transaction fee.
func EscrowRefundUnlockBlock(state EscrowRefundState) uint64 {
	anchor := state.FundedAt
	if state.LastStreamedAt != nil {
		anchor = *state.LastStreamedAt
	}
	return anchor + escrowRefundWindowBlocks
}

// EncodeRefundEscrowCall encodes pallet-escrow's refund_escrow for a lease. Only the escrow's payer
// can sign it, and the chain refuses it before the window has elapsed.
func EncodeRefundEscrowCall(leaseID uint64) []byte {
	call := []byte{escrowPalletIndex, refundEscrowCallIndex}
	return binary.LittleEndian.AppendUint64(call, leaseID)
}
