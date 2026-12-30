package blockchainbridge

import (
	"context"
	"testing"
	"time"
)

func TestEndStoppedLease(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{4}
	const leaseID = 31
	for name, tc := range map[string]struct {
		state     byte
		missing   bool
		foreign   bool
		otherHash bool
		escrow    bool
		keep      bool
		head      uint64
		want      LeaseEnd
		submitted int
	}{
		"active":                        {state: leaseStateActive, want: LeaseEnded, submitted: 1},
		"failed, term running":          {state: leaseStateActive, keep: true, head: 119, want: LeaseKept},
		"failed, term over":             {state: leaseStateActive, keep: true, head: 120, want: LeaseEnded, submitted: 1},
		"failed, ended by another":      {state: leaseStateCompleted, keep: true, want: LeaseNothingToEnd},
		"active with an escrow":         {state: leaseStateActive, escrow: true, want: LeaseHasEscrow},
		"another consumer's":            {state: leaseStateActive, foreign: true, want: LeaseNothingToEnd},
		"another workload's":            {state: leaseStateActive, otherHash: true, want: LeaseNothingToEnd},
		"another workload's, unstarted": {state: leaseStateCreated, otherHash: true, want: LeaseNothingToEnd},
		"never started, before its end": {state: leaseStateCreated, want: LeaseWaitsForEnd, submitted: 1},
		"failed before it started":      {state: leaseStateCreated, keep: true, want: LeaseWaitsForEnd},
		"disputed":                      {state: leaseStateDisputed, want: LeaseNothingToEnd},
		"completed":                     {state: leaseStateCompleted, want: LeaseNothingToEnd},
		"expired":                       {state: leaseStateExpired, want: LeaseNothingToEnd},
		"unknown to this chain":         {missing: true, want: LeaseNothingToEnd},
		"completed with an escrow":      {state: leaseStateCompleted, escrow: true, want: LeaseNothingToEnd},
	} {
		t.Run(name, func(t *testing.T) {
			chain := &fakeScheduleChain{storage: map[string][]byte{}, head: tc.head}
			registrar := newLeaseTestRegistrar(t, chain)
			consumer := registrar.account
			if tc.foreign {
				consumer = providerAccount(0x77)
			}
			// The lease the chain holds may be of another workload than the record's.
			recorded := hash
			if tc.otherHash {
				recorded = [32]byte{9}
			}
			if !tc.missing {
				chain.put(leaseStorageKey(leaseID), leaseStorageRecord(provider, consumer, recorded, tc.state))
			}
			if tc.escrow {
				chain.put(escrowStorageKey(leaseID), []byte{1})
			}
			chain.onSubmit = func(*fakeScheduleChain) { setLeaseState(chain, leaseID, leaseStateCompleted) }
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, err := registrar.EndStoppedLease(ctx, leaseID, hash, tc.keep)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want || len(chain.submitted) != tc.submitted {
				t.Fatalf("got %s with %d submissions, want %s with %d", got, len(chain.submitted), tc.want, tc.submitted)
			}
		})
	}
}
