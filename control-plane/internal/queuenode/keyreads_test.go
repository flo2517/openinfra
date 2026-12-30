package queuenode

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/callerauth"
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

// Kept answers, unknown leases included, last readCacheTTL; a key answer is kept the same way; a failed key read is not.
func TestLeaseAndKeyAnswersAreKeptForAShortTime(t *testing.T) {
	f := newFixture(t)
	reads := 0
	f.node.cfg.Leases = countingLeases{leases: f.leases, reads: &reads}
	req := callerauth.Request{Source: "203.0.113.5", Account: f.account}
	for _, id := range []uint64{7, 7, 99, 99} {
		if _, _, err := f.node.consumerOf(req, id); err != nil {
			t.Fatal(err)
		}
	}
	if reads != 2 {
		t.Fatalf("lease reads = %d, want 2 (one known lease, one unknown lease)", reads)
	}
	f.now = f.now.Add(readCacheTTL)
	if _, _, err := f.node.consumerOf(req, 7); err != nil {
		t.Fatal(err)
	}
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
	if _, err := f.node.keyOf(req); err == nil {
		t.Fatal("a failed key read must be an error")
	}
	if _, err := f.node.keyOf(req); err != nil {
		t.Fatalf("the next read succeeds: %v", err)
	}
	if _, err := f.node.keyOf(req); err != nil {
		t.Fatal(err)
	}
	if keyReads != 2 {
		t.Fatalf("key reads = %d, want 2: the failed one is not kept, the good one is", keyReads)
	}
}

// QG222 (a): only a real read spends the caller's budget. A kept answer, however many times it is used, costs nothing.
func TestKeptAnswersSpendNoBudget(t *testing.T) {
	f := newFixture(t)
	req := callerauth.Request{Source: "203.0.113.5", Account: f.account, LeaseID: 7}
	if _, _, err := f.node.consumerOf(req, 7); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if _, _, err := f.node.consumerOf(req, 7); err != nil {
			t.Fatal(err)
		}
	}
	f.node.sourceReads.mu.Lock()
	spent := len(f.node.sourceReads.per["203.0.113.5"])
	f.node.sourceReads.mu.Unlock()
	if spent != 1 {
		t.Fatalf("one real read and 50 kept answers spent %d reads, want 1", spent)
	}
}

// QG222 (b): a slow read holds no lock another key or a kept answer waits for, and one key has one read in flight.
func TestASlowReadDelaysNoOtherKey(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	var calls atomic.Int32
	slow := [32]byte{0xaa}
	fast := [32]byte{0xbb}
	f.node.cfg.AccountKey = func(a [32]byte) ([32]byte, error) {
		calls.Add(1)
		if a == slow {
			<-release
		}
		return a, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = f.node.keyOf(callerauth.Request{Source: "198.51.100.1", Account: slow})
		}()
	}
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		_, _ = f.node.keyOf(callerauth.Request{Source: "198.51.100.2", Account: fast})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a read for another key waited behind a slow read")
	}
	close(release)
	wg.Wait()
	if got := calls.Load(); got != 2 {
		t.Fatalf("AccountKey ran %d times, want 2: one for the slow key (shared by both callers) and one for the fast key", got)
	}
}

// QG222 (c): answers and sources that have expired are dropped; both tables have a hard cap.
func TestExpiredAnswersAndSourcesAreDropped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var l sourceLimits
	for _, src := range []string{"a", "b", "c"} {
		if !l.allow(now, src) {
			t.Fatal("first call from a new source must pass")
		}
	}
	later := now.Add(2 * time.Minute)
	if !l.allow(later, "d") {
		t.Fatal("a new source must pass")
	}
	if got := l.sourceCount(); got != 1 {
		t.Fatalf("idle sources kept: %d, want 1 (only the source that just called)", got)
	}

	var c readCache[int, int]
	noSpend := func() error { return nil }
	for k := 0; k < 5; k++ {
		if _, err := c.get(now, k, make(chan struct{}, 1), noSpend, func() (int, error) { return k, nil }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.get(later, 99, make(chan struct{}, 1), noSpend, func() (int, error) { return 99, nil }); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	kept := len(c.entries)
	c.mu.Unlock()
	if kept != 6 {
		// Expired answers are dropped only when the table is full: nothing is dropped below the cap.
		t.Fatalf("kept answers = %d below the cap, want 6", kept)
	}
	for k := 0; k < maxKeptAnswers; k++ {
		if _, err := c.get(later, 1000+k, make(chan struct{}, 1), noSpend, func() (int, error) { return 0, nil }); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	capped := len(c.entries)
	c.mu.Unlock()
	if capped > maxKeptAnswers {
		t.Fatalf("kept answers = %d, above the cap %d", capped, maxKeptAnswers)
	}
}

// QG222: each IPv6 /64 is one budget, and IPv4 addresses are their own.
func TestIPv6BudgetIsPerSixtyFourBits(t *testing.T) {
	a := sourceKey(net.ParseIP("2001:db8:1:2::1"))
	b := sourceKey(net.ParseIP("2001:db8:1:2:ffff::9"))
	c := sourceKey(net.ParseIP("2001:db8:1:3::1"))
	if a != b {
		t.Fatalf("two addresses in one /64 have two budgets: %s and %s", a, b)
	}
	if a == c {
		t.Fatal("two /64s share a budget")
	}
	if sourceKey(net.ParseIP("203.0.113.5")) != "203.0.113.5" {
		t.Fatal("an IPv4 address is its own budget")
	}
}
