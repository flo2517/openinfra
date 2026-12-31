package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
)

// tlsTestPair makes a throwaway CA and a server certificate for name, signed by that CA.
func tlsTestPair(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gateway test CA"},
		NotBefore: notBefore, NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, pool
}

// A customer's own TLS server behind the listener answers its page to the visitor who asks by the
// name: the listener passes the handshake through unchanged, so the visitor checks the certificate
// against the name end to end. Another name, with no proven lease, gets no page.
func TestOwnNameServesTLSEndToEnd(t *testing.T) {
	const name = "shop.example.test"
	const page = "tls-page"
	cert, roots := tlsTestPair(t, name)

	tln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: pki.CurvePreferences()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tln.Close() })
	go func() {
		for {
			c, err := tln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.Write([]byte(page))
			}(c)
		}
	}()

	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	replica := &sniReplica{ln: tln}
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	own.set(name, 1)
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: replica})); err != nil {
		t.Fatal(err)
	}

	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: roots, CurvePreferences: pki.CurvePreferences()})
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, len(page))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("the page through the listener: %v", err)
	}
	if string(got) != page {
		t.Fatalf("the page: got %q, want %q", got, page)
	}
	if st := conn.ConnectionState(); len(st.VerifiedChains) == 0 || st.ServerName != name {
		t.Fatalf("the certificate was not verified for %s: %+v", name, st.ServerName)
	}

	// Another name has no proven lease: the listener gives it no page.
	other, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	oc := tls.Client(other, &tls.Config{ServerName: "other.example.test", RootCAs: roots, CurvePreferences: pki.CurvePreferences()})
	oc.SetDeadline(time.Now().Add(10 * time.Second))
	if n, err := io.ReadFull(oc, make([]byte, len(page))); err == nil {
		t.Fatalf("a name with no proven lease got %d bytes", n)
	}
}
