package networkvalidator

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
)

// testAuthority is a certificate authority that signs mailbox certificates.
type testAuthority struct {
	certificate *x509.Certificate
	key         ed25519.PrivateKey
}

func newTestAuthority(t *testing.T, seed byte) testAuthority {
	t.Helper()
	key := rrKey(seed)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(seed)), Subject: pkix.Name{CommonName: "mailbox test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testAuthority{certificate, key}
}

func (a testAuthority) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.certificate.Raw})
}

func (a testAuthority) issue(t *testing.T, key crypto.Signer, address string) tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(100), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP(address)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, key.Public(), a.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// RR9f: a "no record" answer counts only from a mailbox whose certificate the
// configured authorities signed. Any other server on the path gives no verdict.
func TestOnlyAVerifiedMailboxCanAnswerNoRecord(t *testing.T) {
	trusted, other := newTestAuthority(t, 40), newTestAuthority(t, 41)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		certificate tls.Certificate
		maxVersion  uint16
		bundle      []byte
		want        EndpointSource
	}{
		{"signed by the configured authority", trusted.issue(t, rrKey(42), "127.0.0.1"), 0, trusted.pem(), SourceNone},
		{"signed by another authority", other.issue(t, rrKey(42), "127.0.0.1"), 0, trusted.pem(), SourceUnanswered},
		{"issued for another address", trusted.issue(t, rrKey(42), "127.0.0.2"), 0, trusted.pem(), SourceUnanswered},
		{"an RSA certificate", trusted.issue(t, rsaKey, "127.0.0.1"), 0, trusted.pem(), SourceUnanswered},
		{"TLS 1.2", trusted.issue(t, rrKey(42), "127.0.0.1"), tls.VersionTLS12, trusted.pem(), SourceUnanswered},
		{"no authority configured", trusted.issue(t, rrKey(42), "127.0.0.1"), 0, nil, SourceUnanswered},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			server.TLS = &tls.Config{
				Certificates: []tls.Certificate{tc.certificate}, MaxVersion: tc.maxVersion, CurvePreferences: pki.CurvePreferences(),
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			mailbox, err := ParseMailbox(server.URL, false)
			if err != nil {
				t.Fatal(err)
			}
			reader := NewRecordReader([]Mailbox{mailbox}, rrGenesis, false)
			reader.AllowSingleMailboxVerdicts()
			if tc.bundle != nil {
				if err := reader.TrustMailboxCAs(tc.bundle); err != nil {
					t.Fatal(err)
				}
			}
			if _, source := reader.Endpoint(context.Background(), accountOf(rrKey(43)), true); source != tc.want {
				t.Fatalf("source = %v, want %v", source, tc.want)
			}
		})
	}
}

func TestAMailboxCABundleWithNoCertificateIsRefused(t *testing.T) {
	if err := NewRecordReader(nil, rrGenesis, false).TrustMailboxCAs([]byte("not PEM")); err == nil {
		t.Fatal("a bundle with no certificate must be refused")
	}
}
