package blockchainbridge

import (
	"context"
	"testing"
	"time"
)

// CP-21, NL3: a call whose transaction is still in flight is joined, not signed again, so a retry
// after a timeout cannot become a second transaction.
func TestEnsureLeaseCreatedJoinsItsOwnInFlightSubmission(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{9, 8, 7}
	const leaseID = 78
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	// The create_lease extrinsic enters the pool but is not included: nothing lands.

	first, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := registrar.EnsureLeaseCreated(first, leaseID, provider, hash, leaseTestDuration); err == nil {
		t.Fatal("the first call must time out while the lease is not included")
	}
	second, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	if _, err := registrar.EnsureLeaseCreated(second, leaseID, provider, hash, leaseTestDuration); err == nil {
		t.Fatal("the retry must also wait, not succeed")
	}
	if n := len(chain.submitted); n != 1 {
		t.Fatalf("submitted %d extrinsics for one call; the retry must join the first, want 1", n)
	}
}

// CP-21: the registrar lock covers the submission only. A call waiting for finality does not hold
// the lock, so another call can take it.
func TestRegistrarLockIsFreeWhileAnAdmissionWaitsForFinality(t *testing.T) {
	provider, hash := providerAccount(0x12), [32]byte{4, 4, 4}
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := registrar.EnsureLeaseCreated(ctx, 79, provider, hash, leaseTestDuration)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	probe, stop := context.WithCancel(context.Background())
	stop()
	if err := registrar.mu.acquire(probe); err != nil {
		t.Fatal("the registrar lock is still held while the call waits for finality")
	}
	registrar.mu.Unlock()
	if err := <-done; err == nil {
		t.Fatal("the lease never finalized, so the call must end with an error")
	}
}

// NL5: a transaction the node refused is not in the pool, so the next call signs a new one instead of
// joining a transaction that does not exist.
func TestRefusedSubmissionIsNotJoined(t *testing.T) {
	provider, hash := providerAccount(0x13), [32]byte{5, 5, 5}
	const leaseID = 80
	chain := &fakeScheduleChain{storage: map[string][]byte{}, refuse: 1}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.onSubmit = func(c *fakeScheduleChain) {
		c.mu.Lock()
		c.storage[leaseStorageKey(leaseID)] = leaseStorageRecord(provider, registrar.account, hash, leaseStateCreated)
		c.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := registrar.EnsureLeaseCreated(ctx, leaseID, provider, hash, leaseTestDuration); err == nil {
		t.Fatal("the refused submission must return its error")
	}
	if _, err := registrar.EnsureLeaseCreated(ctx, leaseID, provider, hash, leaseTestDuration); err != nil {
		t.Fatalf("after a refusal the next call must submit again and succeed: %v", err)
	}
	if n := len(chain.submitted); n != 2 {
		t.Fatalf("submitted %d extrinsics, want 2 (the refused one and its replacement)", n)
	}
}
