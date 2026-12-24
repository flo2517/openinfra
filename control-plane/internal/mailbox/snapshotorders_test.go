package mailbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func snapshotOrderPath(leaseID, sequence uint64) string {
	return snapshotOrdersPathBase + strconv.FormatUint(leaseID, 10) + "/" + strconv.FormatUint(sequence, 10)
}

func putSnapshotOrderReq(h http.Handler, leaseID, sequence uint64, body []byte, sig []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, snapshotOrderPath(leaseID, sequence), bytes.NewReader(body))
	req.Header.Set(SnapshotOrderSignatureHdr, hex.EncodeToString(sig))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func consumerOrderSig(leaseID, sequence uint64, body []byte) []byte {
	digest := SnapshotOrderPutDigest(testGenesis, leaseID, sequence, body)
	return ed25519.Sign(testKey(), digest[:])
}

func getSnapshotOrderReq(h http.Handler, leaseID, sequence uint64) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, snapshotOrderPath(leaseID, sequence), nil))
	return rec
}

func TestSnapshotOrderAcceptedAndServed(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	body := validEnvelope()
	h := server.Handler()
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT status = %d, body %q", rec.Code, rec.Body.String())
	}
	rec := getSnapshotOrderReq(h, 7, 1)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatalf("GET status = %d, bytes equal = %v", rec.Code, bytes.Equal(rec.Body.Bytes(), body))
	}
	if rec := getSnapshotOrderReq(h, 7, 2); rec.Code != http.StatusNotFound {
		t.Fatalf("absent sequence GET = %d, want 404", rec.Code)
	}
}

func TestSnapshotOrderIdenticalResendSucceedsDifferentBytesConflict(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	h := server.Handler()
	body := validEnvelope()
	sig := consumerOrderSig(7, 1, body)
	if rec := putSnapshotOrderReq(h, 7, 1, body, sig); rec.Code != http.StatusOK {
		t.Fatalf("first PUT = %d", rec.Code)
	}
	if rec := putSnapshotOrderReq(h, 7, 1, body, sig); rec.Code != http.StatusOK {
		t.Fatalf("identical resend = %d, want 200", rec.Code)
	}
	other := append(append([]byte(nil), body...), 0x01)
	if rec := putSnapshotOrderReq(h, 7, 1, other, consumerOrderSig(7, 1, other)); rec.Code != http.StatusConflict {
		t.Fatalf("different bytes at a taken sequence = %d, want 409", rec.Code)
	}
}

func TestSnapshotOrderRefusalsBeforeStorage(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.withLease(8, LeaseStateCompleted, false)
	h := server.Handler()
	body := validEnvelope()

	cases := []struct {
		name   string
		lease  uint64
		seq    uint64
		body   []byte
		sig    []byte
		status int
	}{
		{"forged signature", 7, 1, body, make([]byte, ed25519.SignatureSize), http.StatusForbidden},
		{"signature for another sequence", 7, 2, body, consumerOrderSig(7, 1, body), http.StatusForbidden},
		{"lease not Active", 8, 1, body, consumerOrderSig(8, 1, body), http.StatusConflict},
		{"unknown lease", 9, 1, body, consumerOrderSig(9, 1, body), http.StatusNotFound},
		{"sequence too far above highest", 7, MaxSnapshotOrderSequenceGap + 1, body, consumerOrderSig(7, MaxSnapshotOrderSequenceGap+1, body), http.StatusUnprocessableEntity},
	}
	for _, c := range cases {
		if rec := putSnapshotOrderReq(h, c.lease, c.seq, c.body, c.sig); rec.Code != c.status {
			t.Errorf("%s: status = %d, want %d (%q)", c.name, rec.Code, c.status, rec.Body.String())
		}
	}
	if _, ok := server.orders.Get(7, 1); ok {
		t.Fatal("a refused order was stored")
	}
}

func TestSnapshotOrderMalformedRequestsRefused(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	h := server.Handler()
	body := validEnvelope()
	req := httptest.NewRequest(http.MethodPut, snapshotOrdersPathBase+"07/1", bytes.NewReader(body))
	req.Header.Set(SnapshotOrderSignatureHdr, hex.EncodeToString(consumerOrderSig(7, 1, body)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-canonical lease id = %d, want 400", rec.Code)
	}
	if rec := putSnapshotOrderReq(h, 7, 1, body, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing signature = %d, want 400", rec.Code)
	}
	big := make([]byte, MaxSnapshotOrderBytes+1)
	if rec := putSnapshotOrderReq(h, 7, 1, big, consumerOrderSig(7, 1, big)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized order = %d, want 413", rec.Code)
	}
	del := httptest.NewRequest(http.MethodDelete, snapshotOrderPath(7, 1), nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, del)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE = %d, want 405", rec.Code)
	}
}

func TestSnapshotOrderPerLeaseCountAndByteCaps(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	h := server.Handler()
	for seq := uint64(1); seq <= MaxSnapshotOrdersPerLease; seq++ {
		body := []byte(fmt.Sprintf("order-%d", seq))
		if rec := putSnapshotOrderReq(h, 7, seq, body, consumerOrderSig(7, seq, body)); rec.Code != http.StatusOK {
			t.Fatalf("order %d = %d", seq, rec.Code)
		}
	}
	// The count cap is reached; the next sequence is inside the gap but full.
	body := []byte("one-more")
	seq := uint64(MaxSnapshotOrdersPerLease + 1)
	if rec := putSnapshotOrderReq(h, 7, seq, body, consumerOrderSig(7, seq, body)); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("order past the count cap = %d, want 429", rec.Code)
	}
}

func TestSnapshotOrdersDroppedWhenLeaseEnds(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	h := server.Handler()
	body := validEnvelope()
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d", rec.Code)
	}
	validator.withLease(7, LeaseStateCompleted, false)
	server.SweepOnce(t.Context())
	if _, ok := server.orders.Get(7, 1); ok {
		t.Fatal("orders of an ended lease were kept")
	}
}

func TestSnapshotOrderChainUnavailableRefuses(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.failReads = true
	body := validEnvelope()
	rec := putSnapshotOrderReq(server.Handler(), 7, 1, body, consumerOrderSig(7, 1, body))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("chain down = %d, want 503", rec.Code)
	}
}

func TestSnapshotOrderDroppedOnceNoLongerLive(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.setHead(100)
	h := server.Handler()
	body := validEnvelope()
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d", rec.Code)
	}
	validator.setHead(100 + snapshotOrderLifetimeBlocks - 1)
	server.SweepOnce(t.Context())
	if _, ok := server.orders.Get(7, 1); !ok {
		t.Fatal("order dropped one block before it could no longer be live")
	}
	validator.setHead(100 + snapshotOrderLifetimeBlocks + snapshotOrderMarginBlocks)
	server.SweepOnce(t.Context())
	if _, ok := server.orders.Get(7, 1); ok {
		t.Fatal("order kept after it could no longer be live")
	}
}

func TestSnapshotOrderCapCountsOnlyWhatIsStillHeld(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.setHead(100)
	h := server.Handler()
	for seq := uint64(1); seq <= MaxSnapshotOrdersPerLease; seq++ {
		body := []byte(fmt.Sprintf("order-%d", seq))
		if rec := putSnapshotOrderReq(h, 7, seq, body, consumerOrderSig(7, seq, body)); rec.Code != http.StatusOK {
			t.Fatalf("order %d = %d", seq, rec.Code)
		}
	}
	// A day later, and past the margin, the old ones are dead, so a new order fits.
	validator.setHead(100 + snapshotOrderLifetimeBlocks + snapshotOrderMarginBlocks)
	seq := uint64(MaxSnapshotOrdersPerLease + 1)
	body := []byte("after-the-cap")
	if rec := putSnapshotOrderReq(h, 7, seq, body, consumerOrderSig(7, seq, body)); rec.Code != http.StatusOK {
		t.Fatalf("order after the old ones expired = %d, want 200 (%q)", rec.Code, rec.Body.String())
	}
	// The highest seen is kept: the earlier sequences stay used after their drops.
	if got := server.orders.highestFor(7); got != seq {
		t.Fatalf("highest seen = %d after the drops, want %d", got, seq)
	}
}

func TestSnapshotOrderLowestHeldIsServed(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.setHead(100)
	h := server.Handler()
	if rec := getLowestReq(h, 7); rec.Code != http.StatusNotFound {
		t.Fatalf("lowest on an empty lease = %d, want 404", rec.Code)
	}
	for _, seq := range []uint64{2, 3} {
		body := []byte(fmt.Sprintf("o-%d", seq))
		if rec := putSnapshotOrderReq(h, 7, seq, body, consumerOrderSig(7, seq, body)); rec.Code != http.StatusOK {
			t.Fatalf("PUT %d = %d", seq, rec.Code)
		}
	}
	rec := getLowestReq(h, 7)
	if rec.Code != http.StatusOK || rec.Body.String() != "2" {
		t.Fatalf("lowest = %d %q, want 200 \"2\"", rec.Code, rec.Body.String())
	}
	raw := httptest.NewRecorder()
	h.ServeHTTP(raw, httptest.NewRequest(http.MethodGet, snapshotOrdersPathBase+"07", nil))
	if raw.Code != http.StatusBadRequest {
		t.Fatalf("non-canonical lease = %d, want 400", raw.Code)
	}
}

func getLowestReq(h http.Handler, leaseID uint64) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, snapshotOrdersPathBase+strconv.FormatUint(leaseID, 10), nil))
	return rec
}

func TestSnapshotOrderSequenceNeverReusedAfterItsEntryIsDropped(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.setHead(100)
	h := server.Handler()
	old := validEnvelope()
	if rec := putSnapshotOrderReq(h, 7, 1, old, consumerOrderSig(7, 1, old)); rec.Code != http.StatusOK {
		t.Fatalf("PUT 1 = %d", rec.Code)
	}
	validator.setHead(100 + snapshotOrderLifetimeBlocks + snapshotOrderMarginBlocks)
	server.SweepOnce(t.Context())
	if _, ok := server.orders.Get(7, 1); ok {
		t.Fatal("expired entry still held")
	}
	// A new order at the same sequence is refused, even with different bytes.
	fresh := append(append([]byte(nil), old...), 0x02)
	if rec := putSnapshotOrderReq(h, 7, 1, fresh, consumerOrderSig(7, 1, fresh)); rec.Code != http.StatusConflict {
		t.Fatalf("new order at a dropped sequence = %d, want 409", rec.Code)
	}
	// The next sequence is accepted.
	if rec := putSnapshotOrderReq(h, 7, 2, fresh, consumerOrderSig(7, 2, fresh)); rec.Code != http.StatusOK {
		t.Fatalf("next sequence = %d, want 200", rec.Code)
	}
	// Sequence 0 is never an order.
	if rec := putSnapshotOrderReq(h, 7, 0, fresh, consumerOrderSig(7, 0, fresh)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("sequence 0 = %d, want 422", rec.Code)
	}
}

// snapshotServer is testServer with the snapshot order route switched on.
func snapshotServer(t *testing.T) (*Server, *fakeValidator, *Store, *recordingLogger) {
	t.Helper()
	server, validator, store, log := testServer(t)
	server.enableSnapshotOrdersInMemory(DefaultMaxSnapshotLeases)
	return server, validator, store, log
}

func TestSnapshotOrderRouteOffAnswers404AndStoresNothing(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(7, LeaseStateActive, false)
	h := server.Handler()
	body := validEnvelope()
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusNotFound {
		t.Fatalf("PUT with the route off = %d, want 404", rec.Code)
	}
	if rec := getSnapshotOrderReq(h, 7, 1); rec.Code != http.StatusNotFound {
		t.Fatalf("GET with the route off = %d, want 404", rec.Code)
	}
	if rec := getLowestReq(h, 7); rec.Code != http.StatusNotFound {
		t.Fatalf("lowest with the route off = %d, want 404", rec.Code)
	}
	if server.orders != nil {
		t.Fatal("a snapshot order store exists with the route off")
	}
	server.SweepOnce(t.Context()) // must not touch the absent store
}

func TestSnapshotOrderRouteOnAcceptsAndStores(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	h := server.Handler()
	body := validEnvelope()
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT with the route on = %d, want 200", rec.Code)
	}
	if _, ok := server.orders.Get(7, 1); !ok {
		t.Fatal("order not stored with the route on")
	}
}

func TestSnapshotOrderRefusedFromTheLeaseEnd(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.withEnd(7, 150)
	h := server.Handler()
	validator.setHead(149)
	body := []byte("before-the-end")
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("order before the end = %d", rec.Code)
	}
	validator.setHead(150)
	body = []byte("at-the-end")
	if rec := putSnapshotOrderReq(h, 7, 2, body, consumerOrderSig(7, 2, body)); rec.Code != http.StatusConflict {
		t.Fatalf("order at the end = %d, want 409", rec.Code)
	}
}

func TestSweepDropsALeaseOnceItsEndIsPast(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.withEnd(7, 150)
	validator.setHead(100)
	h := server.Handler()
	body := []byte("held")
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d", rec.Code)
	}
	validator.setHead(149)
	server.sweepSnapshotOrders(context.Background(), validator)
	if _, held := server.orders.Lowest(7); !held {
		t.Fatal("the lease was dropped before its end")
	}
	validator.setHead(150)
	server.sweepSnapshotOrders(context.Background(), validator)
	if _, held := server.orders.Lowest(7); held {
		t.Fatal("the lease is still held once its end is past")
	}
}

func TestSnapshotOrderLeasesPerConsumerAreBounded(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	validator.setHead(100)
	h := server.Handler()
	for lease := uint64(1); lease <= MaxSnapshotLeasesPerConsumer; lease++ {
		validator.withLease(lease, LeaseStateActive, false)
		body := []byte("o")
		if rec := putSnapshotOrderReq(h, lease, 1, body, consumerOrderSig(lease, 1, body)); rec.Code != http.StatusOK {
			t.Fatalf("lease %d = %d", lease, rec.Code)
		}
	}
	extra := uint64(MaxSnapshotLeasesPerConsumer + 1)
	validator.withLease(extra, LeaseStateActive, false)
	body := []byte("o")
	if rec := putSnapshotOrderReq(h, extra, 1, body, consumerOrderSig(extra, 1, body)); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("lease past the consumer's bound = %d, want 429", rec.Code)
	}
}

func TestSnapshotOrderStoreCountsOnlyLeasesThatHoldEntries(t *testing.T) {
	store := NewSnapshotOrderStore(1)
	var consumer [32]byte
	if _, err := store.Put(1, consumer, 1, []byte("a"), 100); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(2, consumer, 1, []byte("b"), 100); !errors.Is(err, ErrOrderStoreFull) {
		t.Fatalf("a second lease while the first holds an entry = %v, want ErrOrderStoreFull", err)
	}
	// Past its lifetime and margin the first lease holds nothing, so it takes no slot.
	later := 100 + snapshotOrderLifetimeBlocks + snapshotOrderMarginBlocks
	if _, err := store.Put(2, consumer, 1, []byte("b"), later); err != nil {
		t.Fatalf("a second lease after the first let go of its entry = %v", err)
	}
}

func TestSnapshotOrderEntryHeldThroughTheMargin(t *testing.T) {
	store := NewSnapshotOrderStore(DefaultMaxSnapshotLeases)
	var consumer [32]byte
	if _, err := store.Put(1, consumer, 1, []byte("a"), 100); err != nil {
		t.Fatal(err)
	}
	store.PruneAll(100 + snapshotOrderLifetimeBlocks)
	if _, held := store.Get(1, 1); !held {
		t.Fatal("the entry was dropped at its lifetime, before the margin")
	}
	store.PruneAll(100 + snapshotOrderLifetimeBlocks + snapshotOrderMarginBlocks)
	if _, held := store.Get(1, 1); held {
		t.Fatal("the entry is still held past its lifetime and margin")
	}
}
