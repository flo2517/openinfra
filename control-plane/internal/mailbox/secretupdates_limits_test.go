package mailbox

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"testing"
)

// putTestSecret stores one signed update for an Active lease and fails the test
// if it is refused.
func putTestSecret(t *testing.T, h http.Handler, leaseID uint64) {
	t.Helper()
	body := validEnvelope()
	if rec := putSecret(h, leaseID, secretTestSID(), 1, body, consumerSecretSig(leaseID, secretTestSID(), 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("lease %d: PUT status = %d: %s", leaseID, rec.Code, rec.Body.String())
	}
}

// The sweep drops the updates of a lease that is over or that the chain does not
// hold, and keeps those of a lease that can still use them.
func TestSweepDropsSecretUpdatesOfFinishedLeases(t *testing.T) {
	server, validator, _, _ := testServer(t)
	h := server.Handler()
	for id := uint64(5); id <= 9; id++ {
		validator.withLease(id, LeaseStateActive, true)
		putTestSecret(t, h, id)
	}
	validator.withLease(5, LeaseStateCompleted, true)
	validator.withLease(6, LeaseStateExpired, true)
	validator.mu.Lock()
	validator.exists[7] = false
	validator.mu.Unlock()
	validator.withLease(9, LeaseStateDisputed, true)

	if deleted := server.SweepOnce(context.Background()); deleted != 3 {
		t.Errorf("SweepOnce = %d, want 3", deleted)
	}
	for id, want := range map[uint64]int{
		5: http.StatusNotFound, 6: http.StatusNotFound, 7: http.StatusNotFound,
		8: http.StatusOK, 9: http.StatusOK,
	} {
		if rec := getSecret(h, id, secretTestSID()); rec.Code != want {
			t.Errorf("lease %d: GET status = %d, want %d", id, rec.Code, want)
		}
	}
}

// An update is held up to and including its not_after block (1000 here), and the
// sweep drops it once the finalized head is past it.
func TestSweepDropsSecretUpdatesPastNotAfter(t *testing.T) {
	server, validator, _, _ := testServer(t)
	h := server.Handler()
	validator.withLease(5, LeaseStateActive, true)
	putTestSecret(t, h, 5)

	validator.setHead(1000)
	server.SweepOnce(context.Background())
	if rec := getSecret(h, 5, secretTestSID()); rec.Code != http.StatusOK {
		t.Fatalf("at the not_after block: GET status = %d, want 200", rec.Code)
	}
	validator.setHead(1001)
	server.SweepOnce(context.Background())
	if rec := getSecret(h, 5, secretTestSID()); rec.Code != http.StatusNotFound {
		t.Fatalf("past the not_after block: GET status = %d, want 404", rec.Code)
	}
}

func TestSecretUpdatePutPastNotAfterIsRefused(t *testing.T) {
	server, validator, _, _ := testServer(t)
	h := server.Handler()
	validator.withLease(5, LeaseStateActive, true)
	validator.setHead(1001)
	body := validEnvelope()
	rec := putSecret(h, 5, secretTestSID(), 1, body, consumerSecretSig(5, secretTestSID(), 1, body))
	if rec.Code != http.StatusConflict {
		t.Fatalf("PUT status = %d, want 409", rec.Code)
	}
	if rec := getSecret(h, 5, secretTestSID()); rec.Code != http.StatusNotFound {
		t.Fatalf("GET status = %d, want 404", rec.Code)
	}
}

// The store has a bound on the number of leases it holds.
func TestSecretUpdateStoreBoundsLeases(t *testing.T) {
	st := NewSecretUpdateStore()
	for lease := uint64(0); lease < 5000; lease++ {
		if err := st.Put(lease, owner(lease), sec(1), 1, 1000, tsiStub(), []byte("x")); err != nil {
			return
		}
	}
	t.Fatal("5000 leases were all accepted: the store has no bound on leases")
}

// The store has a bound on the bytes it holds, across all leases.
func TestSecretUpdateStoreBoundsBytes(t *testing.T) {
	st := NewSecretUpdateStore()
	body := make([]byte, MaxSecretUpdateBytes)
	for i := 0; i < 1024; i++ {
		lease := uint64(i)
		if err := st.Put(lease, owner(lease), sec(1), 1, 1000, tsiStub(), body); err != nil {
			return
		}
	}
	t.Fatal("256 MiB of updates were all accepted: the store has no bound on bytes")
}

// Replacing, deleting and expiring an update all give its bytes back, and a
// refused Put changes nothing.
func TestSecretUpdateStoreAccountsForBytes(t *testing.T) {
	entry := len(tsiStub()) + 100
	st := newSecretUpdateStore(2, 2*entry, DefaultMaxSecretBytesPerConsumer)
	put := func(lease, version, notAfter uint64, size int) error {
		return st.Put(lease, owner(lease), sec(1), version, notAfter, tsiStub(), make([]byte, size))
	}
	for lease := uint64(1); lease <= 2; lease++ {
		if err := put(lease, 1, 1000, 100); err != nil {
			t.Fatalf("lease %d refused: %v", lease, err)
		}
	}
	if err := put(3, 1, 1000, 1); !errors.Is(err, ErrSecretStoreFull) {
		t.Fatalf("third lease: err = %v, want ErrSecretStoreFull", err)
	}
	if err := put(1, 2, 1000, 101); !errors.Is(err, ErrSecretStoreFull) {
		t.Fatalf("larger version: err = %v, want ErrSecretStoreFull", err)
	}
	if pending, _ := st.Get(1, sec(1)); pending.Version != 1 {
		t.Fatalf("after a refused Put: version = %d, want 1", pending.Version)
	}
	if err := put(1, 2, 2000, 100); err != nil {
		t.Fatalf("same-size version refused: %v", err)
	}
	if removed := st.DeleteExpired(1001); removed != 1 {
		t.Fatalf("DeleteExpired = %d, want 1 (lease 2)", removed)
	}
	if err := put(3, 1, 2000, 100); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	st.DeleteLease(1)
	st.DeleteLease(3)
	if st.bytes != 0 || len(st.LeaseIDs()) != 0 {
		t.Fatalf("emptied store: bytes = %d, leases = %v", st.bytes, st.LeaseIDs())
	}
}

func TestSecretUpdatePutOnFullStoreIsRefused(t *testing.T) {
	server, validator, _, _ := testServer(t)
	if err := server.ConfigureSecretUpdates(1, DefaultMaxSecretBytes, DefaultMaxSecretBytesPerConsumer); err != nil {
		t.Fatal(err)
	}
	h := server.Handler()
	validator.withLease(5, LeaseStateActive, true)
	validator.withLease(6, LeaseStateActive, true)
	putTestSecret(t, h, 5)
	body := validEnvelope()
	rec := putSecret(h, 6, secretTestSID(), 1, body, consumerSecretSig(6, secretTestSID(), 1, body))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("PUT status = %d, want 503", rec.Code)
	}
}

// owner gives each lease of a store test its own consumer account.
func owner[T ~int | ~uint64](lease T) [32]byte {
	var account [32]byte
	binary.LittleEndian.PutUint64(account[:], uint64(lease))
	return account
}
