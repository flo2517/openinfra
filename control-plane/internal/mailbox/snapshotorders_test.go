package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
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
	server, validator, _, _ := testServer(t)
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
	server, validator, _, _ := testServer(t)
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
	server, validator, _, _ := testServer(t)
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
	server, validator, _, _ := testServer(t)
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
	server, validator, _, _ := testServer(t)
	validator.withLease(7, LeaseStateActive, false)
	h := server.Handler()
	for seq := uint64(0); seq < MaxSnapshotOrdersPerLease; seq++ {
		body := []byte(fmt.Sprintf("order-%d", seq))
		if rec := putSnapshotOrderReq(h, 7, seq, body, consumerOrderSig(7, seq, body)); rec.Code != http.StatusOK {
			t.Fatalf("order %d = %d", seq, rec.Code)
		}
	}
	// The count cap is reached; the next sequence is inside the gap but full.
	body := []byte("one-more")
	seq := uint64(MaxSnapshotOrdersPerLease)
	if rec := putSnapshotOrderReq(h, 7, seq, body, consumerOrderSig(7, seq, body)); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("order past the count cap = %d, want 429", rec.Code)
	}
}

func TestSnapshotOrdersDroppedWhenLeaseEnds(t *testing.T) {
	server, validator, _, _ := testServer(t)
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
	server, validator, _, _ := testServer(t)
	validator.withLease(7, LeaseStateActive, false)
	validator.failReads = true
	body := validEnvelope()
	rec := putSnapshotOrderReq(server.Handler(), 7, 1, body, consumerOrderSig(7, 1, body))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("chain down = %d, want 503", rec.Code)
	}
}
