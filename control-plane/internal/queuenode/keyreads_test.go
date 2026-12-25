package queuenode

import (
	"context"
	"errors"
	"testing"
	"time"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// A repair read is signed by a node key, so its signature is checked under the account's own bytes and no key in
// force is read for it. An ordinary consumer call still reads the key in force.
func TestRepairReadSignsUnderTheAccountWithoutReadingAKey(t *testing.T) {
	f := newFixture(t)
	keyReads := 0
	f.node.cfg.AccountKey = func(a [32]byte) ([32]byte, error) {
		keyReads++
		return a, nil
	}
	err := f.signed(t, PathRepairRead, &queuev1.RepairReadRequest{QueueId: f.queueID}, &queuev1.RepairReadResponse{}, f.caller, 7)
	if err == nil {
		t.Fatal("a repair read for a queue that is not admitted must be refused")
	}
	if keyReads != 0 {
		t.Fatalf("a repair read read %d keys in force, want none", keyReads)
	}
	// An ordinary consumer call reads the key in force; its error, if any, does not matter here.
	_ = f.signed(t, PathAck, &queuev1.AckRequest{QueueId: f.queueID}, &queuev1.AckResponse{}, f.caller, 7)
	if keyReads == 0 {
		t.Fatal("an ordinary consumer call read no key in force")
	}
}

// countingLeases counts the lease reads the node makes.
type countingLeases struct {
	leases fakeLeases
	reads  *int
}

func (c countingLeases) Consumer(id uint64) ([32]byte, bool) {
	*c.reads++
	return c.leases.Consumer(id)
}

// A lease answer, unknown leases included, is kept for readCacheTTL, and a key answer is kept the same way.
func TestLeaseAndKeyAnswersAreKeptForAShortTime(t *testing.T) {
	f := newFixture(t)
	reads := 0
	f.node.cfg.Leases = countingLeases{leases: f.leases, reads: &reads}
	f.node.consumerOf(7)
	f.node.consumerOf(7)
	f.node.consumerOf(99)
	f.node.consumerOf(99)
	if reads != 2 {
		t.Fatalf("lease reads = %d, want 2 (one known lease, one unknown lease)", reads)
	}
	f.now = f.now.Add(readCacheTTL)
	f.node.consumerOf(7)
	if reads != 3 {
		t.Fatalf("after the time to live the lease is read again: reads = %d, want 3", reads)
	}

	keyReads := 0
	f.node.cfg.AccountKey = func(a [32]byte) ([32]byte, error) {
		keyReads++
		if keyReads == 1 {
			return [32]byte{}, errors.New("chain unavailable")
		}
		return a, nil
	}
	account := f.account
	if _, err := f.node.keyOf(account); err == nil {
		t.Fatal("a failed key read must be an error")
	}
	if _, err := f.node.keyOf(account); err != nil {
		t.Fatalf("the next read succeeds: %v", err)
	}
	if _, err := f.node.keyOf(account); err != nil {
		t.Fatal(err)
	}
	if keyReads != 2 {
		t.Fatalf("key reads = %d, want 2: the failed one is not kept, the good one is", keyReads)
	}
}

// Each source address has its own budget of chain reads a minute, spent before any read is made.
func TestEachSourceHasItsOwnReadBudget(t *testing.T) {
	var l sourceLimits
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < readsPerSourcePerMinute; i++ {
		if !l.allow(now, "203.0.113.5") {
			t.Fatalf("call %d within the budget was refused", i+1)
		}
	}
	if l.allow(now, "203.0.113.5") {
		t.Fatal("a call past the budget must be refused")
	}
	if !l.allow(now, "198.51.100.7") {
		t.Fatal("another source has its own budget")
	}
	if !l.allow(now.Add(time.Minute+time.Second), "203.0.113.5") {
		t.Fatal("the budget is back after a minute")
	}
	if got := readSourceOf(context.Background()); got != "" {
		t.Fatalf("a call without an address has no source: %q", got)
	}
}
