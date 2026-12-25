package blockchainbridge

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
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
	Payer          [32]byte
	Head           uint64
	FundedAt       uint64
	LastStreamedAt *uint64
	LeaseEnded     bool
	LeaseEnd       uint64
	// HasTerminal and TerminalBlock are the block the lease really stopped, from pallet-scheduling's
	// TerminalLeaseBlocks at the same head. The chain counts the refund window from that block.
	HasTerminal   bool
	TerminalBlock uint64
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
	state.Payer = escrow.Payer
	terminal, err := rpc.terminalBlockAt(ctx, leaseID, headHash)
	if err != nil {
		return EscrowRefundState{}, err
	}
	if terminal != "none" {
		block, err := strconv.ParseUint(terminal, 10, 64)
		if err != nil {
			return EscrowRefundState{}, fmt.Errorf("terminal block of lease %d: %w", leaseID, err)
		}
		state.HasTerminal = true
		state.TerminalBlock = block
	}
	state.Head = head
	state.FundedAt = uint64(escrow.FundedAt)
	if escrow.LastStreamedAt != nil {
		streamed := uint64(*escrow.LastStreamedAt)
		state.LastStreamedAt = &streamed
	}
	return state, nil
}

// EscrowRefundUnlockBlock is the first block at which refund_escrow may be signed, as an estimate.
// For an escrow whose lease ran and ended, the window counts from the block the lease really stopped
// (TerminalLeaseBlocks), or from its planned end when no stop was recorded, not from the last payment. Otherwise it counts from the last
// streamed block, or from funding when nothing has streamed. Pauses are not added back. A call
// before the real unlock is refused by the chain, and the fee is lost.
func EscrowRefundUnlockBlock(state EscrowRefundState) uint64 {
	if state.LeaseEnded {
		// LeaseEnd is the block the lease counts as over from; the window counts from it or from funding.
		anchor := state.LeaseEnd
		if state.FundedAt > anchor {
			anchor = state.FundedAt
		}
		return anchor + escrowRefundWindowBlocks
	}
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
