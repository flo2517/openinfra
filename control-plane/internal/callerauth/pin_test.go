package callerauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
)

// selfSigned returns a TLS certificate for key that is valid in [from, to].
func selfSigned(t *testing.T, key ed25519.PrivateKey, from, to time.Time) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "agent"},
		NotBefore:    from,
		NotAfter:     to,
		DNSNames:     []string{"agent.local"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve starts a TLS listener presenting cert and returns its address.
func serve(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: pki.CurvePreferences()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// dial performs the handshake with the same configuration the client uses.
func dial(t *testing.T, addr string, pinned ed25519.PublicKey, at time.Time) error {
	t.Helper()
	conf, err := PinnedTLSConfig(pinned, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", addr, conf)
	if err != nil {
		return err
	}
	return c.Close()
}

func TestPinnedAgentWithItsKeyAndValidCertificateConnects(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	addr := serve(t, selfSigned(t, priv, now.Add(-time.Hour), now.Add(time.Hour)))
	if err := dial(t, addr, pub, now); err != nil {
		t.Fatalf("the pinned Agent should connect: %v", err)
	}
}

func TestAWrongKeyIsRefused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	addr := serve(t, selfSigned(t, priv, now.Add(-time.Hour), now.Add(time.Hour)))
	if err := dial(t, addr, other, now); err == nil {
		t.Fatal("an Agent presenting another key must be refused")
	}
}

func TestAnExpiredCertificateIsRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	addr := serve(t, selfSigned(t, priv, now.Add(-2*time.Hour), now.Add(-time.Hour)))
	if err := dial(t, addr, pub, now); err == nil {
		t.Fatal("an expired certificate must be refused")
	}
}

func TestAPlaintextEndpointIsRefused(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("plaintext, not TLS\r\n"))
			c.Close()
		}
	}()
	if err := dial(t, ln.Addr().String(), pub, time.Now()); err == nil {
		t.Fatal("a plaintext endpoint must be refused")
	}
}
