package mailbox

import (
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/secretupdate"
)

// One byte budget covers every store: what one holds counts against the others.
func TestByteBudgetIsSharedByTheStores(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	validator.withLease(6, LeaseStateActive, false)
	body := validEnvelope()
	if err := server.ConfigureByteBudget(len(body) + 100); err != nil {
		t.Fatal(err)
	}
	if rec := put(server, 5, body); rec.Code != http.StatusOK {
		t.Fatalf("first envelope: status = %d", rec.Code)
	}
	h := server.Handler()
	if rec := putSecret(h, 6, secretTestSID(), 1, body, consumerSecretSig(6, secretTestSID(), 1, body)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("secret update past the budget: status = %d, want 503", rec.Code)
	}
	if rec := put(server, 6, body); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("envelope past the budget: status = %d, want 503", rec.Code)
	}
	// What is dropped gives its bytes back.
	validator.withLease(5, LeaseStateCompleted, false)
	server.SweepOnce(context.Background())
	if rec := put(server, 6, body); rec.Code != http.StatusOK {
		t.Fatalf("after the sweep: status = %d", rec.Code)
	}
}

// A source gets a bounded number of PUTs a minute, and another source its own.
func TestPutsAreLimitedPerSource(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	h := server.Handler()
	send := func(from string) int {
		req := httptest.NewRequest(http.MethodPut, "/envelopes/5", strings.NewReader("x"))
		req.RemoteAddr = from
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	refused := 0
	for i := 0; i < DefaultPutsPerSourcePerMinute+10; i++ {
		if send("192.0.2.1:1000") == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused != 10 {
		t.Fatalf("refused = %d, want 10", refused)
	}
	if code := send("192.0.2.2:1000"); code == http.StatusTooManyRequests {
		t.Fatal("another source was refused")
	}
}

// Lease facts are reused for a short time, so a burst of requests for one lease
// is one chain read.
func TestCachingValidatorReusesLeaseFacts(t *testing.T) {
	inner := newFakeValidator()
	inner.withLease(5, LeaseStateActive, false)
	cached := NewCachingValidator(inner, time.Minute)
	for i := 0; i < 5; i++ {
		if _, _, err := cached.Lease(context.Background(), 5); err != nil {
			t.Fatal(err)
		}
	}
	if inner.stateReads != 1 {
		t.Fatalf("chain reads = %d, want 1", inner.stateReads)
	}
}

// A sweep reads each lease once, however many stores hold something for it.
func TestSweepReadsEachLeaseOnce(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	server.EnableSnapshotOrders(4)
	if rec := put(server, 5, validEnvelope()); rec.Code != http.StatusOK {
		t.Fatalf("envelope: status = %d", rec.Code)
	}
	putTestSecret(t, server.Handler(), 5)
	if err := server.layers.Put(5, []byte("frame"), ^uint64(0), testConsumerAccount()); err != nil {
		t.Fatal(err)
	}
	if err := server.logGrants.Put(5, []byte("frame"), ^uint64(0), testConsumerAccount()); err != nil {
		t.Fatal(err)
	}
	if _, err := server.orders.Put(5, 1, []byte("order"), 0); err != nil {
		t.Fatal(err)
	}
	validator.stateReads = 0
	server.SweepOnce(context.Background())
	if validator.stateReads != 1 {
		t.Fatalf("lease reads in one sweep = %d, want 1", validator.stateReads)
	}
}

// One lease cannot take more than its share of the secret update bytes, and one
// update of the largest size always fits.
func TestSecretUpdateBytesAreLimitedPerLease(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, true)
	h := server.Handler()
	body := make([]byte, MaxSecretUpdateBytes)
	codes := []int{}
	for i := 0; i < 3; i++ {
		sid := sec(byte(i))
		codes = append(codes, putSecret(h, 5, sid, 1, body, consumerSecretSig(5, sid, 1, body)).Code)
	}
	if codes[0] != http.StatusOK || codes[2] != http.StatusTooManyRequests {
		t.Fatalf("statuses = %v, want the first accepted and the third refused with 429", codes)
	}
}

// One consumer account cannot take more than its share either, across leases.
func TestSecretUpdateBytesAreLimitedPerConsumer(t *testing.T) {
	server, validator, _, _ := testServer(t)
	h := server.Handler()
	body := make([]byte, MaxSecretUpdateBytes)
	for lease := uint64(1); lease <= 48; lease++ {
		validator.withLease(lease, LeaseStateActive, true)
		rec := putSecret(h, lease, secretTestSID(), 1, body, consumerSecretSig(lease, secretTestSID(), 1, body))
		if rec.Code == http.StatusTooManyRequests {
			// Another consumer still has room.
			validator.withLeaseAndConsumer(100, LeaseStateActive, true, consumerOf(otherKey()))
			sig := secretupdate.SignConsumer(otherKey(), testGenesis, 100, secretTestSID(), 1, 1000, body, tsiStub())
			if other := putSecret(h, 100, secretTestSID(), 1, body, sig); other.Code != http.StatusOK {
				t.Fatalf("another consumer: status = %d", other.Code)
			}
			return
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("lease %d: status = %d", lease, rec.Code)
		}
	}
	t.Fatal("one consumer stored 12 MiB: there is no share per consumer")
}

// The image-layers and log-grant routes are off unless they are configured.
func TestPartRoutesAreOffByDefault(t *testing.T) {
	server := NewServer(NewStore(8), newFakeValidator(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := server.Handler()
	for _, suffix := range []string{LayersPathSuffix, LogGrantPathSuffix} {
		req := httptest.NewRequest(http.MethodPut, "/envelopes/"+strconv.Itoa(5)+suffix, strings.NewReader("x"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", suffix, rec.Code)
		}
	}
}

func consumerOf(key ed25519.PrivateKey) [32]byte {
	var account [32]byte
	copy(account[:], key.Public().(ed25519.PublicKey))
	return account
}
