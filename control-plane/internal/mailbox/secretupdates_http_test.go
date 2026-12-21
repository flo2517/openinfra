package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/openinfra/network/internal/secretupdate"
)

func secretPath(leaseID uint64, sid [32]byte) string {
	return secretUpdatesPathBase + strconv.FormatUint(leaseID, 10) + "/" + hex.EncodeToString(sid[:])
}

// putSecret sends a SecretUpdate PUT. signer signs the update; nil means the
// default test consumer.
func putSecret(server http.Handler, leaseID uint64, sid [32]byte, version uint64, body []byte, signature []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, secretPath(leaseID, sid), bytes.NewReader(body))
	req.Header.Set(SecretVersionHeader, strconv.FormatUint(version, 10))
	req.Header.Set(SecretNotAfterHeader, "1000")
	req.Header.Set(ConsumerSignatureHdr, hex.EncodeToString(signature))
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func consumerSecretSig(leaseID uint64, sid [32]byte, version uint64, body []byte) []byte {
	return secretupdate.SignConsumer(testKey(), testGenesis, leaseID, sid, version, 1000, body)
}

func otherKey() ed25519.PrivateKey {
	var seed [32]byte
	seed[0] = 0x99
	return ed25519.NewKeyFromSeed(seed[:])
}

func secretTestSID() [32]byte { return secretupdate.SecretID("db-password") }

func TestSecretUpdateAcceptedFromActiveLeaseConsumer(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	body := validEnvelope()
	rec := putSecret(server.Handler(), 5, secretTestSID(), 1, body, consumerSecretSig(5, secretTestSID(), 1, body))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	if v, got, ok := server.secrets.Get(5, secretTestSID()); !ok || v != 1 || !bytes.Equal(got, body) {
		t.Fatalf("pending update not stored: (%d, ok=%v)", v, ok)
	}
}

// Only an Active lease takes updates. Every other state is refused with 409
// and nothing is stored.
func TestSecretUpdateRefusedUnlessLeaseIsActive(t *testing.T) {
	for name, state := range map[string]byte{
		"created":   LeaseStateCreated,
		"completed": LeaseStateCompleted,
		"expired":   LeaseStateExpired,
		"disputed":  LeaseStateDisputed,
	} {
		t.Run(name, func(t *testing.T) {
			server, validator, _, _ := testServer(t)
			validator.withLease(5, state, false)
			body := validEnvelope()
			rec := putSecret(server.Handler(), 5, secretTestSID(), 1, body, consumerSecretSig(5, secretTestSID(), 1, body))
			if rec.Code != http.StatusConflict {
				t.Fatalf("state %d: status = %d, want 409", state, rec.Code)
			}
			if _, _, ok := server.secrets.Get(5, secretTestSID()); ok {
				t.Fatalf("state %d: an update was stored for a non-Active lease", state)
			}
		})
	}
}

func TestSecretUpdateForgedHighVersionIsRefused(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	attacker := secretupdate.SignConsumer(
		// a key other than the lease consumer's
		otherKey(), testGenesis, 5, secretTestSID(), 1<<40, 1000, validEnvelope())
	rec := putSecret(server.Handler(), 5, secretTestSID(), 1<<40, validEnvelope(), attacker)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if _, _, ok := server.secrets.Get(5, secretTestSID()); ok {
		t.Fatal("a forged update was stored")
	}
}

// Deliberate portability: the same consumer-signed update is accepted by two
// independent mailboxes. The digest names no mailbox, and the version rule makes
// the second copy harmless.
func TestSameSignedUpdateAcceptedByTwoMailboxes(t *testing.T) {
	body := validEnvelope()
	sig := consumerSecretSig(5, secretTestSID(), 2, body)
	for i := 0; i < 2; i++ {
		server, validator, _, _ := testServer(t)
		validator.withLease(5, LeaseStateActive, false)
		if rec := putSecret(server.Handler(), 5, secretTestSID(), 2, body, sig); rec.Code != http.StatusOK {
			t.Fatalf("mailbox %d: status = %d", i, rec.Code)
		}
	}
}

func TestSecretUpdateStaleVersionIsConflict(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	body := validEnvelope()
	h := server.Handler()
	if rec := putSecret(h, 5, secretTestSID(), 3, body, consumerSecretSig(5, secretTestSID(), 3, body)); rec.Code != http.StatusOK {
		t.Fatalf("v3 status = %d", rec.Code)
	}
	if rec := putSecret(h, 5, secretTestSID(), 2, body, consumerSecretSig(5, secretTestSID(), 2, body)); rec.Code != http.StatusConflict {
		t.Fatalf("stale v2 status = %d, want 409", rec.Code)
	}
}

func TestSecretUpdateChainUnavailableRefuses(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	validator.failReads = true
	body := validEnvelope()
	rec := putSecret(server.Handler(), 5, secretTestSID(), 1, body, consumerSecretSig(5, secretTestSID(), 1, body))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (fail closed)", rec.Code)
	}
	if _, _, ok := server.secrets.Get(5, secretTestSID()); ok {
		t.Fatal("stored while the chain was unavailable")
	}
}

func getSecret(h http.Handler, leaseID uint64, sid [32]byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, secretPath(leaseID, sid), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// The Agent pulls the newest pending update: version in a header, the signed
// body unchanged. A missing one is 404, and a stale PUT never replaces it.
func TestSecretUpdateGetServesTheNewestPendingUpdate(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	h := server.Handler()
	if rec := getSecret(h, 5, secretTestSID()); rec.Code != http.StatusNotFound {
		t.Fatalf("empty GET status = %d, want 404", rec.Code)
	}
	body := validEnvelope()
	if rec := putSecret(h, 5, secretTestSID(), 4, body, consumerSecretSig(5, secretTestSID(), 4, body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT status = %d", rec.Code)
	}
	rec := getSecret(h, 5, secretTestSID())
	if rec.Code != http.StatusOK || rec.Header().Get(SecretVersionHeader) != "4" || !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatalf("GET = %d, version %q", rec.Code, rec.Header().Get(SecretVersionHeader))
	}
	if rec := putSecret(h, 5, secretTestSID(), 3, body, consumerSecretSig(5, secretTestSID(), 3, body)); rec.Code != http.StatusConflict {
		t.Fatalf("stale PUT status = %d, want 409", rec.Code)
	}
	if rec := getSecret(h, 5, secretTestSID()); rec.Header().Get(SecretVersionHeader) != "4" {
		t.Fatal("a stale PUT replaced the pending update")
	}
}
