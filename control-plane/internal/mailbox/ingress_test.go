package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/envelopesig"
)

func ingressServer(t *testing.T) (http.Handler, *fakeValidator, *Server) {
	t.Helper()
	server, validator, _, _ := testServer(t)
	if err := server.ConfigureIngress(16, 4); err != nil {
		t.Fatal(err)
	}
	return server.Handler(), validator, server
}

func putIngressFrame(handler http.Handler, leaseID uint64, slot int, frame, signature []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/envelopes/"+itoa(leaseID)+"/ingress/"+itoa(uint64(slot)), bytes.NewReader(frame))
	req.Header.Set(SignatureHeader, "0x"+hex.EncodeToString(signature))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func getIngressSlot(handler http.Handler, leaseID uint64, slot int) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/envelopes/"+itoa(leaseID)+"/ingress/"+itoa(uint64(slot)), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// signedIngress builds the frame and its PUT signature with the given key.
func signedIngress(key ed25519.PrivateKey, leaseID uint64, slot uint8, revision, notAfter uint64, sealed []byte) ([]byte, []byte) {
	frame := envelopesig.SignIngressFrame(key, testGenesis, leaseID, slot, revision, notAfter, sealed)
	return frame, envelopesig.IngressDeclaration.SignPut(key, testGenesis, leaseID, frame)
}

func TestAnIngressFrameIsAcceptedFromTheConsumerAndServedAtItsSlot(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 2, 1, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 2, frame, put); rec.Code != http.StatusOK {
		t.Fatalf("PUT status = %d, body %q", rec.Code, rec.Body.String())
	}
	if got := getIngressSlot(handler, 5, 2); got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), frame) {
		t.Fatalf("GET slot 2 = %d, frame served: %v", got.Code, bytes.Equal(got.Body.Bytes(), frame))
	}
	if got := getIngressSlot(handler, 5, 1); got.Code != http.StatusNotFound {
		t.Fatalf("an empty slot answered %d, want 404", got.Code)
	}
}

func TestAnIngressFrameSignedByAnotherAccountIsRefusedBeforeAnythingIsStored(t *testing.T) {
	handler, validator, server := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	frame, put := signedIngress(other, 5, 0, 1, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, frame, put); rec.Code != http.StatusForbidden {
		t.Fatalf("PUT by another account = %d, want 403", rec.Code)
	}
	if server.ingress.Len() != 0 {
		t.Fatal("a refused PUT left a lease in the store")
	}
}

func TestAFrameMovedToAnotherSlotOrLeaseIsRefused(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	validator.withLease(6, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(3600), sealedBytes())

	if rec := putIngressFrame(handler, 5, 1, frame, put); rec.Code != http.StatusBadRequest {
		t.Fatalf("a slot-0 frame PUT to slot 1 = %d, want 400", rec.Code)
	}
	// The same bytes and the same PUT signature, sent for another lease.
	if rec := putIngressFrame(handler, 6, 0, frame, put); rec.Code != http.StatusForbidden {
		t.Fatalf("a lease-5 frame PUT to lease 6 = %d, want 403", rec.Code)
	}
}

func TestAnIngressSlotReplacesOnlyWithALaterRevision(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	first, firstPut := signedIngress(testKey(), 5, 0, 1, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, first, firstPut); rec.Code != http.StatusOK {
		t.Fatalf("revision 1 = %d", rec.Code)
	}
	if rec := putIngressFrame(handler, 5, 0, first, firstPut); rec.Code != http.StatusConflict {
		t.Fatalf("the same revision again = %d, want 409", rec.Code)
	}
	second, secondPut := signedIngress(testKey(), 5, 0, 2, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, second, secondPut); rec.Code != http.StatusOK {
		t.Fatalf("revision 2 = %d", rec.Code)
	}
	if got := getIngressSlot(handler, 5, 0); !bytes.Equal(got.Body.Bytes(), second) {
		t.Fatal("the slot does not serve the later revision")
	}
}

func TestAWithdrawalStaysAndAnOldDeclarationCannotComeBack(t *testing.T) {
	handler, validator, server := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	// Revision 1 is held with a short life; then the withdrawal (revision 2) replaces it.
	old, oldPut := signedIngress(testKey(), 5, 0, 1, futureNotAfter(2), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, old, oldPut); rec.Code != http.StatusOK {
		t.Fatalf("revision 1 = %d", rec.Code)
	}
	withdrawal, wPut := signedIngress(testKey(), 5, 0, 2, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, withdrawal, wPut); rec.Code != http.StatusOK {
		t.Fatalf("withdrawal = %d", rec.Code)
	}
	// Once the short-lived frame has passed, the revision floor still refuses the old one.
	server.ingress.Get(5, 0, futureNotAfter(10)) // expires whatever was held at that time
	if rec := putIngressFrame(handler, 5, 0, old, oldPut); rec.Code != http.StatusConflict {
		t.Fatalf("an old declaration after the withdrawal = %d, want 409", rec.Code)
	}
}

func TestAnExpiredIngressFrameIsRefused(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(0), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, frame, put); rec.Code != http.StatusBadRequest {
		t.Fatalf("expired frame = %d, want 400", rec.Code)
	}
}

func TestAnIngressFrameBeyondTheLifetimeIsRefused(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(maxIngressLifetime+3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, frame, put); rec.Code != http.StatusBadRequest {
		t.Fatalf("frame beyond the lifetime = %d, want 400", rec.Code)
	}
}

func TestAnOversizedIngressFrameIsRefused(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(3600), bytes.Repeat([]byte{1}, MaxIngressBytes))
	if rec := putIngressFrame(handler, 5, 0, frame, put); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized frame = %d, want 413", rec.Code)
	}
}

func TestAFourthSlotIsNotARoute(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 3, 1, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 4, frame, put); rec.Code == http.StatusOK {
		t.Fatal("slot 4 accepted a frame")
	}
	if rec := getIngressSlot(handler, 5, 4); rec.Code == http.StatusOK {
		t.Fatal("slot 4 served a frame")
	}
}

func TestTheIngressRouteIsOffUntilConfigured(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(server.Handler(), 5, 0, frame, put); rec.Code != http.StatusNotFound {
		t.Fatalf("unconfigured route = %d, want 404", rec.Code)
	}
}

func TestAnEndedLeaseRefusesAndDeletesItsDeclarations(t *testing.T) {
	handler, validator, server := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, frame, put); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d", rec.Code)
	}
	setLeaseState(validator, 5, LeaseStateCompleted)
	if rec := getIngressSlot(handler, 5, 0); rec.Code != http.StatusGone {
		t.Fatalf("GET after the lease ended = %d, want 410", rec.Code)
	}
	if server.ingress.Len() != 0 {
		t.Fatal("the declarations of an ended lease were kept")
	}
	next, nextPut := signedIngress(testKey(), 5, 0, 2, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, next, nextPut); rec.Code != http.StatusConflict {
		t.Fatalf("PUT to an ended lease = %d, want 409", rec.Code)
	}
}

func TestTheIngressPathParsesOnlyFourSlots(t *testing.T) {
	if _, slot, ok := IngressPath("/envelopes/12/ingress/3"); !ok || slot != 3 {
		t.Fatal("slot 3 did not parse")
	}
	for _, bad := range []string{"/envelopes/12/ingress/4", "/envelopes/12/ingress/x", "/envelopes/12/ingress"} {
		if _, _, ok := IngressPath(bad); ok {
			t.Fatalf("%s parsed as a declaration slot", bad)
		}
	}
}

// TestTheSweepClearsEndedLeasesAndExpiredFrames: LH21. Nobody has to GET a slot for it to go.
func TestTheSweepClearsEndedLeasesAndExpiredFrames(t *testing.T) {
	handler, validator, server := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	validator.withLease(6, LeaseStateActive, false)
	f5, p5 := signedIngress(testKey(), 5, 0, 1, futureNotAfter(3600), sealedBytes())
	f6, p6 := signedIngress(testKey(), 6, 0, 1, futureNotAfter(3600), sealedBytes())
	if putIngressFrame(handler, 5, 0, f5, p5).Code != http.StatusOK || putIngressFrame(handler, 6, 0, f6, p6).Code != http.StatusOK {
		t.Fatal("setup PUTs refused")
	}
	setLeaseState(validator, 5, LeaseStateCompleted)
	server.SweepOnce(t.Context())
	if server.ingress.Len() != 1 {
		t.Fatalf("after the sweep %d leases remain, want 1 (the live one)", server.ingress.Len())
	}
	if got := getIngressSlot(handler, 6, 0); got.Code != http.StatusOK {
		t.Fatalf("the live lease lost its declaration: %d", got.Code)
	}
}

// TestASlotsNotAfterMayNotShrink: LH22's check at PUT. A withdrawal lasts at least as long as
// every earlier frame of its slot.
func TestASlotsNotAfterMayNotShrink(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	long, longPut := signedIngress(testKey(), 5, 0, 1, futureNotAfter(20000), sealedBytes())
	if putIngressFrame(handler, 5, 0, long, longPut).Code != http.StatusOK {
		t.Fatal("the first frame was refused")
	}
	short, shortPut := signedIngress(testKey(), 5, 0, 2, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, short, shortPut); rec.Code != http.StatusBadRequest {
		t.Fatalf("a shorter later frame = %d, want 400", rec.Code)
	}
}

// TestAFrameLastsAtMostOneDay: LH23. The route no longer accepts a 30-day declaration.
func TestAFrameLastsAtMostOneDay(t *testing.T) {
	handler, validator, _ := ingressServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(2*24*3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, frame, put); rec.Code != http.StatusBadRequest {
		t.Fatalf("a two-day frame = %d, want 400", rec.Code)
	}
}
