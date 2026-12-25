package main

import (
	"fmt"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// notStartedAdvice is what a customer is told about a lease that has not started, from the state
// read at the finalized head. It names the free way out and the block it becomes free from. It
// changes nothing and sends nothing.
func notStartedAdvice(state blockchainbridge.UnstartedLeaseState, leaseID uint64, chain string) []string {
	if !state.Found {
		return nil
	}
	if state.Confirmed {
		return []string{"the provider confirmed the deployment; this lease is starting or running"}
	}
	stopFrom := blockchainbridge.UnstartedStopFreeBlock(state)
	abandonFrom := blockchainbridge.UnstartedAbandonBlock(state)
	return []string{
		fmt.Sprintf("not started: scheduled at block %d, finalized head %d", state.ScheduledAt, state.Head),
		"if this workload uses image layers, its provider may refuse them; a refused lease stays pending and does not start",
		fmt.Sprintf("to get the deposit and the escrow back in one call, burning nothing: from block %d run `tenantctl stop --wallet <seed> --chain %s --lease-id %d`", stopFrom, chain, leaseID),
		fmt.Sprintf("before block %d, a stop burns the scheduling deposit", stopFrom),
		fmt.Sprintf("from block %d anyone may run `tenantctl abandon --wallet <seed> --chain %s --lease %d`: the deposit comes back, and the escrow stays held until it is claimed", abandonFrom, chain, leaseID),
	}
}

// printNotStartedAdvice reads the lease at the finalized head and prints the advice above.
func printNotStartedAdvice(state blockchainbridge.UnstartedLeaseState, leaseID uint64, chain string) {
	for _, line := range notStartedAdvice(state, leaseID, chain) {
		fmt.Println("  " + line)
	}
}
