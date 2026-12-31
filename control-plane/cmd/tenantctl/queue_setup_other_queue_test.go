package main

import (
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
)

// The bundle of another queue of the same owner is refused whatever its version, so the file of one queue is never
// replaced by the setup of another.
func TestRefuseOtherQueueBundleRefusesAnyVersionOfAnotherQueue(t *testing.T) {
	mine := []byte{1, 1, 1, 1}
	other := []byte{2, 2, 2, 2}
	for _, version := range []uint32{1, 2, 9} {
		prev := &queueregistry.Bundle{QueueID: other, Version: version}
		if err := refuseOtherQueueBundle(prev, mine); err == nil {
			t.Fatalf("a version %d bundle of another queue must be refused", version)
		}
	}
	same := &queueregistry.Bundle{QueueID: mine, Version: 1}
	if err := refuseOtherQueueBundle(same, mine); err != nil {
		t.Fatalf("the bundle of this queue is not refused by this check: %v", err)
	}
}
