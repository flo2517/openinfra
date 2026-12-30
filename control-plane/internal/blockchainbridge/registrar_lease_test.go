package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

// ADR-045 Amendment 2: the bridge never signs Sudo for a lease. These tests
// run the registrar against the finalized-state fake of onchainschedule_test.go
// and model the provider's own activate_lease with activateAsProvider.

const leaseTestDuration = uint32(20)

func leaseStorageRecord(provider, consumer, hash [32]byte, state byte) []byte {
	value := append(append(append([]byte{}, provider[:]...), consumer[:]...), hash[:]...)
	value = binary.LittleEndian.AppendUint32(value, 100)
	value = binary.LittleEndian.AppendUint32(value, 100+leaseTestDuration)
	return append(value, state)
}

// setLeaseState rewrites the stored lease's state byte (the last byte of the
// 105-byte record), the way a finalized transition would.
func setLeaseState(chain *fakeScheduleChain, leaseID uint64, state byte) {
	chain.mu.Lock()
	defer chain.mu.Unlock()
	key := leaseStorageKey(leaseID)
	value := append([]byte{}, chain.storage[key]...)
	value[len(value)-1] = state
	chain.storage[key] = value
}

// activateAsProvider is what the Agent's signed activate_lease does on chain:
// Created -> Active. The Control Plane has no way to do this itself.
func activateAsProvider(chain *fakeScheduleChain, leaseID uint64) {
	setLeaseState(chain, leaseID, leaseStateActive)
}

// extrinsicCall returns the call bytes of a signed extrinsic produced by
// signCall: length prefix, then version, signer type, account, signature
// type, signature, mortal era (2), nonce, tip, and the call.
func extrinsicCall(t *testing.T, raw []byte) []byte {
	t.Helper()
	_, lenOffset, err := decodeCompactUint(raw)
	if err != nil {
		t.Fatalf("decode extrinsic length prefix: %v", err)
	}
	body := raw[lenOffset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64
	after := body[fixedPrefix+2:]
	_, nonceLen, err := decodeCompactUint(after)
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	_, tipLen, err := decodeCompactUint(after[nonceLen:])
	if err != nil {
		t.Fatalf("decode tip: %v", err)
	}
	return after[nonceLen+tipLen:]
}

func newLeaseTestRegistrar(t *testing.T, chain *fakeScheduleChain) *Registrar {
	t.Helper()
	server := httptest.NewServer(chain.handler(t))
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	registrar := newTipBumpTestRegistrar(t, rpc)
	registrar.pollInterval = 2 * time.Millisecond
	return registrar
}

func assertNoSudoOnTheLeasePath(t *testing.T, chain *fakeScheduleChain) {
	t.Helper()
	chain.mu.Lock()
	defer chain.mu.Unlock()
	for _, raw := range chain.submitted {
		call := extrinsicCall(t, raw)
		if len(call) >= 2 && call[0] == sudoPalletIndex && call[1] == sudoCallIndex {
			t.Fatalf("a Sudo-wrapped extrinsic was submitted on the lease path: %x", call)
		}
		if len(call) >= 2 && call[0] == leasePalletIndex && call[1] == 1 {
			t.Fatalf("the retired update_lease_state (call_index 1) was submitted: %x", call)
		}
	}
}

func TestEnsureLeaseCreatedCreatesOnceAndIsIdempotent(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{9, 8, 7}
	const leaseID = 77
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.onSubmit = func(c *fakeScheduleChain) {
		// The create_lease extrinsic lands: the lease appears, Created.
		c.mu.Lock()
		c.storage[leaseStorageKey(leaseID)] = leaseStorageRecord(provider, registrar.account, hash, leaseStateCreated)
		c.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	lease, err := registrar.EnsureLeaseCreated(ctx, leaseID, provider, hash, leaseTestDuration)
	if err != nil {
		t.Fatal(err)
	}
	if lease.State != leaseStateCreated || lease.LeaseID != leaseID || len(lease.FinalizedBlockHash) != 32 {
		t.Fatalf("unexpected lease: %+v", lease)
	}
	again, err := registrar.EnsureLeaseCreated(ctx, leaseID, provider, hash, leaseTestDuration)
	if err != nil || again.State != leaseStateCreated {
		t.Fatalf("second call: %+v, %v", again, err)
	}

	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want exactly one create_lease", len(chain.submitted))
	}
	want := []byte{leasePalletIndex, createLeaseCallIndex}
	want = binary.LittleEndian.AppendUint64(want, leaseID)
	want = append(want, provider[:]...)
	want = append(want, hash[:]...)
	want = binary.LittleEndian.AppendUint32(want, leaseTestDuration)
	if got := extrinsicCall(t, chain.submitted[0]); !bytes.Equal(got, want) {
		t.Fatalf("submitted call %x, want the plain signed create_lease %x", got, want)
	}
	assertNoSudoOnTheLeasePath(t, chain)
}

func TestEnsureLeaseCreatedReturnsAnExistingLeaseWithoutSubmitting(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{1}
	for _, state := range []byte{leaseStateCreated, leaseStateActive} {
		chain := &fakeScheduleChain{storage: map[string][]byte{}}
		registrar := newLeaseTestRegistrar(t, chain)
		chain.put(leaseStorageKey(5), leaseStorageRecord(provider, registrar.account, hash, state))
		lease, err := registrar.EnsureLeaseCreated(context.Background(), 5, provider, hash, leaseTestDuration)
		if err != nil || lease.State != state {
			t.Fatalf("state %d: %+v, %v", state, lease, err)
		}
		if len(chain.submitted) != 0 {
			t.Fatalf("state %d: an existing lease must not be re-created, submitted %d", state, len(chain.submitted))
		}
	}
}

func TestEnsureLeaseCreatedRefusesAMismatchedOrTerminalLease(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{1}
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(5), leaseStorageRecord(provider, registrar.account, hash, leaseStateCreated))
	if _, err := registrar.EnsureLeaseCreated(context.Background(), 5, providerAccount(0x22), hash, leaseTestDuration); err == nil {
		t.Fatal("a lease for another provider must be refused")
	}
	chain.put(leaseStorageKey(6), leaseStorageRecord(provider, registrar.account, hash, leaseStateExpired))
	if _, err := registrar.EnsureLeaseCreated(context.Background(), 6, provider, hash, leaseTestDuration); !errors.Is(err, ErrLeaseTerminalState) {
		t.Fatalf("an Expired lease: err = %v, want ErrLeaseTerminalState", err)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("nothing may be submitted for a refused lease, got %d", len(chain.submitted))
	}
}

func TestWaitLeaseActiveReturnsOnceTheProviderActivated(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{4}
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(9), leaseStorageRecord(provider, registrar.account, hash, leaseStateCreated))
	go func() {
		time.Sleep(30 * time.Millisecond)
		activateAsProvider(chain, 9)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lease, err := registrar.WaitLeaseActive(ctx, 9, provider, hash, leaseTestDuration)
	if err != nil {
		t.Fatal(err)
	}
	if lease.State != leaseStateActive || len(lease.FinalizedBlockHash) != 32 || lease.FinalizedBlockNumber == 0 {
		t.Fatalf("unexpected lease: %+v", lease)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("WaitLeaseActive must only watch, it submitted %d extrinsics", len(chain.submitted))
	}
}

func TestWaitLeaseActiveTimesOutWhileTheLeaseStaysCreated(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{4}
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(9), leaseStorageRecord(provider, registrar.account, hash, leaseStateCreated))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err := registrar.WaitLeaseActive(ctx, 9, provider, hash, leaseTestDuration)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a deadline error: the Control Plane cannot activate the lease itself", err)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("a timeout must not trigger any submission, got %d", len(chain.submitted))
	}
}

func TestWaitLeaseActiveReportsATerminalStateDistinctly(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{4}
	for _, state := range []byte{leaseStateCompleted, leaseStateExpired, leaseStateDisputed} {
		chain := &fakeScheduleChain{storage: map[string][]byte{}}
		registrar := newLeaseTestRegistrar(t, chain)
		chain.put(leaseStorageKey(9), leaseStorageRecord(provider, registrar.account, hash, state))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		_, err := registrar.WaitLeaseActive(ctx, 9, provider, hash, leaseTestDuration)
		cancel()
		if !errors.Is(err, ErrLeaseTerminalState) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("state %d: err = %v, want ErrLeaseTerminalState and not a timeout", state, err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("state %d: a terminal state must fail at once, took %s", state, time.Since(start))
		}
	}
}

func TestWaitLeaseActiveRefusesALeaseThatDoesNotMatchTheRequest(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{4}
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(9), leaseStorageRecord(provider, registrar.account, hash, leaseStateActive))
	if _, err := registrar.WaitLeaseActive(context.Background(), 9, provider, [32]byte{5}, leaseTestDuration); err == nil {
		t.Fatal("an Active lease for another resource hash must not satisfy the wait")
	}
}

// A custodial lease's consumer IS the bridge account, so it completes with the
// consumer-signed request_completion -- no Sudo, no update_lease_state.
func TestEnsureLeaseCompletedSignsRequestCompletionAsTheConsumer(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{4}
	const leaseID = 31
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(leaseID), leaseStorageRecord(provider, registrar.account, hash, leaseStateActive))
	chain.onSubmit = func(*fakeScheduleChain) { setLeaseState(chain, leaseID, leaseStateCompleted) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lease, err := registrar.EnsureLeaseCompleted(ctx, leaseID, hash)
	if err != nil || lease.State != leaseStateCompleted {
		t.Fatalf("%+v, %v", lease, err)
	}
	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want one request_completion", len(chain.submitted))
	}
	want := binary.LittleEndian.AppendUint64([]byte{leasePalletIndex, requestCompletionCallIndex}, leaseID)
	if got := extrinsicCall(t, chain.submitted[0]); !bytes.Equal(got, want) {
		t.Fatalf("submitted call %x, want %x", got, want)
	}
	assertNoSudoOnTheLeasePath(t, chain)

	// Repeating it is a no-op on a Completed lease.
	if _, err := registrar.EnsureLeaseCompleted(ctx, leaseID, hash); err != nil || len(chain.submitted) != 1 {
		t.Fatalf("repeat: %v, submitted %d", err, len(chain.submitted))
	}
}

func TestEnsureLeaseCompletedEndsADisputedLease(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{4}
	const leaseID = 32
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(leaseID), leaseStorageRecord(provider, registrar.account, hash, leaseStateDisputed))
	chain.onSubmit = func(*fakeScheduleChain) { setLeaseState(chain, leaseID, leaseStateCompleted) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lease, err := registrar.EnsureLeaseCompleted(ctx, leaseID, hash)
	if err != nil || lease.State != leaseStateCompleted || len(chain.submitted) != 1 {
		t.Fatalf("%+v, %v, submitted %d", lease, err, len(chain.submitted))
	}
}

func TestEnsureLeaseCompletedRefusesALeaseTheBridgeDoesNotOwn(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(1), leaseStorageRecord(providerAccount(0x11), providerAccount(0x33), [32]byte{4}, leaseStateActive))
	if _, err := registrar.EnsureLeaseCompleted(context.Background(), 1, [32]byte{4}); err == nil {
		t.Fatal("completing another tenant's lease must be refused before anything is signed")
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("submitted %d extrinsics", len(chain.submitted))
	}
}

// The whole push-path handshake against the fake: create, the Agent
// activates, the wait observes it -- with no Sudo anywhere.
func TestLeaseHandshakeCreateThenProviderActivationThenWait(t *testing.T) {
	provider, hash := providerAccount(0x11), [32]byte{6}
	const leaseID = 3
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.onSubmit = func(c *fakeScheduleChain) {
		c.mu.Lock()
		c.storage[leaseStorageKey(leaseID)] = leaseStorageRecord(provider, registrar.account, hash, leaseStateCreated)
		c.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := registrar.EnsureLeaseCreated(ctx, leaseID, provider, hash, leaseTestDuration); err != nil {
		t.Fatal(err)
	}
	short, shortCancel := context.WithTimeout(ctx, 40*time.Millisecond)
	_, err := registrar.WaitLeaseActive(short, leaseID, provider, hash, leaseTestDuration)
	shortCancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("before the provider activates: err = %v, want a deadline error", err)
	}
	activateAsProvider(chain, leaseID)
	lease, err := registrar.WaitLeaseActive(ctx, leaseID, provider, hash, leaseTestDuration)
	if err != nil || lease.State != leaseStateActive {
		t.Fatalf("after the provider activates: %+v, %v", lease, err)
	}
	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want exactly the create_lease", len(chain.submitted))
	}
	assertNoSudoOnTheLeasePath(t, chain)
}

// A restored database can hold an id under which this account has another
// workload's lease: nothing is signed for it.
func TestEnsureLeaseCompletedLeavesAnotherWorkloadsLease(t *testing.T) {
	const leaseID = 31
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(leaseID), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateActive))
	_, err := registrar.EnsureLeaseCompleted(context.Background(), leaseID, [32]byte{5})
	if !errors.Is(err, ErrLeaseOfAnotherWorkload) || len(chain.submitted) != 0 {
		t.Fatalf("err = %v with %d submissions, want another workload's lease left alone", err, len(chain.submitted))
	}
}

// An id another account holds asks for another one, and nothing is signed
// under it.
func TestEnsureLeaseCreatedReportsATakenID(t *testing.T) {
	const leaseID = 31
	provider, hash := providerAccount(0x11), [32]byte{4}
	for name, state := range map[string]byte{"live": leaseStateActive, "ended": leaseStateCompleted} {
		t.Run(name, func(t *testing.T) {
			chain := &fakeScheduleChain{storage: map[string][]byte{}}
			registrar := newLeaseTestRegistrar(t, chain)
			chain.put(leaseStorageKey(leaseID), leaseStorageRecord(provider, providerAccount(0x77), hash, state))
			_, err := registrar.EnsureLeaseCreated(context.Background(), leaseID, provider, hash, leaseTestDuration)
			if !errors.Is(err, ErrLeaseNumberTaken) || len(chain.submitted) != 0 {
				t.Fatalf("err = %v with %d submissions, want the id reported as taken", err, len(chain.submitted))
			}
		})
	}
}
