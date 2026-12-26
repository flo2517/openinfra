package blockchainbridge

import (
	"encoding/binary"
	"testing"
)

// A System.ExtrinsicFailed record for the extrinsic at index 2, with a module error of pallet 19 (scheduling)
// code 1 (NoEligibleProvider), must be named "Scheduling.NoEligibleProvider".
func TestDispatchFailureNamesSchedulingRefusal(t *testing.T) {
	events := []byte{0x09, 0x09} // unrelated bytes before the record
	events = append(events, 0)   // Phase::ApplyExtrinsic
	events = binary.LittleEndian.AppendUint32(events, 2)
	events = append(events, 0, 1, dispatchErrorModule, 19, 1) // System, ExtrinsicFailed, Module{19, 1}
	failure := findDispatchFailure(events, 2)
	if failure == nil {
		t.Fatal("no dispatch failure found for index 2")
	}
	if got := failure.reason(); got != "Scheduling.NoEligibleProvider" {
		t.Fatalf("reason = %q", got)
	}
}

func TestDispatchFailureOfAnotherIndexIsNotTheOrder(t *testing.T) {
	events := []byte{0}
	events = binary.LittleEndian.AppendUint32(events, 1)
	events = append(events, 0, 1, dispatchErrorModule, 19, 1)
	if failure := findDispatchFailure(events, 2); failure != nil {
		t.Fatalf("index 2 matched a record for index 1: %+v", failure)
	}
}
