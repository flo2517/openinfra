package blockchainbridge

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// The abandon call is the scheduling pallet's abandon_unstarted_lease: pallet index, call index,
// then the lease id, little-endian.
func TestEncodeAbandonUnstartedCallIsSchedulingAbandonForTheLease(t *testing.T) {
	want := append([]byte{schedulingPalletIndex, abandonUnstartedLeaseCallIndex}, 0, 0, 0, 0, 0, 0, 0, 0)
	binary.LittleEndian.PutUint64(want[2:], 4294967296)
	if got := EncodeAbandonUnstartedCall(4294967296); !bytes.Equal(got, want) {
		t.Fatalf("call = %x, want %x", got, want)
	}
}

// The abandon is allowed from the scheduling block plus the deployment timeout, not before.
func TestUnstartedAbandonBlockIsSchedulingPlusTimeout(t *testing.T) {
	state := UnstartedLeaseState{Found: true, ScheduledAt: 100}
	if got := UnstartedAbandonBlock(state); got != 100+deploymentTimeoutBlocks {
		t.Fatalf("abandon block = %d, want %d", got, 100+deploymentTimeoutBlocks)
	}
}
