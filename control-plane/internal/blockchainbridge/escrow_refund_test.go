package blockchainbridge

import (
	"bytes"
	"testing"
)

// The refund window is one runtime day at the block time the chain uses.
func TestRefundWindowMatchesTheRuntimeDay(t *testing.T) {
	if got := uint64(24*60*60) / uint64(BlockSeconds); got != escrowRefundWindowBlocks {
		t.Fatalf("a day is %d blocks, the window constant is %d", got, escrowRefundWindowBlocks)
	}
}

// The unlock block counts from the last streamed block when there is one, else from funding.
func TestRefundUnlockCountsFromTheLastStreamOrFunding(t *testing.T) {
	funded := EscrowRefundState{Found: true, FundedAt: 1000}
	if got := EscrowRefundUnlockBlock(funded); got != 1000+escrowRefundWindowBlocks {
		t.Fatalf("funded only: %d", got)
	}
	streamed := uint64(5000)
	withStream := EscrowRefundState{Found: true, FundedAt: 1000, LastStreamedAt: &streamed}
	if got := EscrowRefundUnlockBlock(withStream); got != 5000+escrowRefundWindowBlocks {
		t.Fatalf("streamed: %d", got)
	}
}

// refund_escrow is pallet 17, call 2, then the lease id as u64 little-endian.
func TestRefundEscrowCallEncoding(t *testing.T) {
	want := []byte{17, 2, 7, 0, 0, 0, 0, 0, 0, 0}
	if got := EncodeRefundEscrowCall(7); !bytes.Equal(got, want) {
		t.Fatalf("encoding %x, want %x", got, want)
	}
}
