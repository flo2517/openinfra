package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The advice names the stop from the block it is free, the abandon from its block, and the layers
// possibility, and it says a stop before that block burns the deposit.
func TestNotStartedAdviceNamesTheStopAndTheAbandonBlocks(t *testing.T) {
	state := blockchainbridge.UnstartedLeaseState{Found: true, ScheduledAt: 1000, Head: 1100}
	text := strings.Join(notStartedAdvice(state, 42, "ws://127.0.0.1:9944"), "\n")
	for _, want := range []string{
		"from block 1200 run `tenantctl stop",
		"before block 1200, a stop burns the scheduling deposit",
		"from block 5096 anyone may run `tenantctl abandon",
		"--lease 42",
		"image layers",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("advice lacks %q:\n%s", want, text)
		}
	}
}

// A lease the provider confirmed, or one with no record, gets no stop-or-abandon advice.
func TestNotStartedAdviceIsSilentWhenThereIsNothingPending(t *testing.T) {
	if got := notStartedAdvice(blockchainbridge.UnstartedLeaseState{Found: false}, 1, "x"); got != nil {
		t.Fatalf("no record: %v", got)
	}
	confirmed := notStartedAdvice(blockchainbridge.UnstartedLeaseState{Found: true, Confirmed: true}, 1, "x")
	if len(confirmed) != 1 || !strings.Contains(confirmed[0], "confirmed") {
		t.Fatalf("confirmed: %v", confirmed)
	}
}
