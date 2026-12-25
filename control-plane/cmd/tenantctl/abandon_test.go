package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestAbandonIsRefusedBeforeTheTimeoutWithTheBlock(t *testing.T) {
	state := blockchainbridge.UnstartedLeaseState{Found: true, ScheduledAt: 1000, Head: 1500}
	err := leaseAbandonDecision(state, 7, false)
	if err == nil || !strings.Contains(err.Error(), "allowed from block 5096") || !strings.Contains(err.Error(), "too early") {
		t.Fatalf("early abandon: %v", err)
	}
}

func TestAbandonIsAllowedFromTheBlockAndNotAfterAConfirmation(t *testing.T) {
	due := uint64(1000 + 4096)
	if err := leaseAbandonDecision(blockchainbridge.UnstartedLeaseState{Found: true, ScheduledAt: 1000, Head: due}, 7, false); err != nil {
		t.Fatalf("at the block: %v", err)
	}
	confirmed := blockchainbridge.UnstartedLeaseState{Found: true, Confirmed: true, ScheduledAt: 1000, Head: due + 10}
	if err := leaseAbandonDecision(confirmed, 7, false); err == nil || !strings.Contains(err.Error(), "confirmed") {
		t.Fatalf("confirmed lease: %v", err)
	}
}

// A lease already released reads as done: running the command again is safe and changes nothing.
func TestAbandonOfAReleasedLeaseIsDoneNotAFailure(t *testing.T) {
	err := leaseAbandonDecision(blockchainbridge.UnstartedLeaseState{Found: false, Head: 5000}, 7, false)
	if !errors.Is(err, errDone) {
		t.Fatalf("released lease: %v", err)
	}
}

func TestApproxWaitPhrasesBlocksAsTime(t *testing.T) {
	cases := map[uint64]string{30: "90 seconds", 2000: "100 minutes", 4000: "3.3 hours"}
	for blocks, want := range cases {
		if got := approxWait(blocks); got != want {
			t.Errorf("approxWait(%d) = %q, want %q", blocks, got, want)
		}
	}
}

// IL68: a lease whose escrow is still held is not abandoned; the stop is named, from its block.
func TestAbandonRefusesWhileTheEscrowIsHeldAndNamesTheStop(t *testing.T) {
	state := blockchainbridge.UnstartedLeaseState{Found: true, ScheduledAt: 1000, Head: 1300}
	err := leaseAbandonDecision(state, 7, true)
	if err == nil || !strings.Contains(err.Error(), "tenantctl stop") || !strings.Contains(err.Error(), "from block 1200") {
		t.Fatalf("held escrow: %v", err)
	}
}
