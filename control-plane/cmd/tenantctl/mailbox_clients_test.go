package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"github.com/openinfra/network/internal/pki"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A mailbox with its own private certificate (Ed25519, as the mailboxes require) is reached with the client that
// trusts that certificate, for the grant and for the envelope; the default client cannot reach it.
func TestAMailboxWithAPrivateCertificateIsReachedWithItsOwnClient(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "private mailbox"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}, MinVersion: tls.VersionTLS13, CurvePreferences: pki.CurvePreferences()}
	srv.StartTLS()
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "mailbox-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	clients, err := mailboxClients(srv.URL, caPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	status, err := putLogGrantPart(ctx, clients[srv.URL], srv.URL, 1, []byte("frame"), []byte("sig"))
	if err != nil || status != http.StatusOK {
		t.Fatalf("with its own certificate: status %d, err %v", status, err)
	}
	if _, err := putLogGrantPart(ctx, &http.Client{}, srv.URL, 1, []byte("frame"), []byte("sig")); err == nil {
		t.Fatal("the default client reached a private certificate: the check proves nothing")
	}
	if _, err := mailboxClients(srv.URL, ""); err == nil {
		t.Fatal("an https mailbox without --mailbox-ca was accepted")
	}
}
