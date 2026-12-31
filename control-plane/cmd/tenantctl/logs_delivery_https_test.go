package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
)

// ed25519TLSServer serves https with a self-signed Ed25519 certificate for 127.0.0.1. The mailbox client accepts
// only Ed25519 leaves (ADR-048), so httptest's default RSA certificate would be refused.
func ed25519TLSServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		CurvePreferences: pki.CurvePreferences(),
	}
	srv.StartTLS()
	return srv
}

// A rerun of a held delivery sends nothing to an https mailbox it has no client for: with no --mailbox-ca, with a
// CA that the saved address is not listed for, and with the right CA it delivers and removes the saved file.
func TestRerunRefusesAnHTTPSMailboxWithoutItsOwnClient(t *testing.T) {
	var hits atomic.Int64
	srv := ed25519TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	const otherMailbox = "https://other.example:9443"

	cases := []struct {
		name        string
		mailboxes   string
		ca          string
		wantRefusal string
	}{
		{"no CA, no mailboxes", "", "", "pass --mailboxes and --mailbox-ca as in the first run"},
		{"no CA, saved address listed", srv.URL, "", "--mailbox-ca is required"},
		{"CA, saved address not listed", otherMailbox, caFile, "pass --mailboxes and --mailbox-ca as in the first run"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pending.json")
			if err := savePendingDelivery(path, pendingDelivery{LeaseID: 7, Envelope: []byte("env"), Signature: []byte("sig"), Locators: []string{srv.URL}}); err != nil {
				t.Fatal(err)
			}
			before := hits.Load()
			err := redeliverHeldLease(heldLeaseError{lease: 7}, path, c.ca, c.mailboxes, nil)
			if err == nil || !strings.Contains(err.Error(), c.wantRefusal) {
				t.Fatalf("want a refusal containing %q, got %v", c.wantRefusal, err)
			}
			if n := hits.Load() - before; n != 0 {
				t.Fatalf("%d request(s) sent to the https mailbox; want none", n)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("the saved envelope must be kept on a refusal: %v", err)
			}
		})
	}

	t.Run("right CA and address: delivered and the saved file removed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pending.json")
		if err := savePendingDelivery(path, pendingDelivery{LeaseID: 7, Envelope: []byte("env"), Signature: []byte("sig"), Locators: []string{srv.URL}}); err != nil {
			t.Fatal(err)
		}
		before := hits.Load()
		if err := redeliverHeldLease(heldLeaseError{lease: 7}, path, caFile, srv.URL, nil); err != nil {
			t.Fatalf("delivery with the right CA refused: %v", err)
		}
		if n := hits.Load() - before; n != 1 {
			t.Fatalf("want one PUT to the mailbox, got %d", n)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("the saved file should be removed after delivery, stat err %v", err)
		}
	})
}
