package main

// ADR-048 (issue #242, PR #258 owner review) tests for the fallback
// server TLS config: the single-fixed-CA mode's client certificates must
// carry an Ed25519 leaf, exactly like pki.ServerTLSConfig's. The P-256
// material is a committed testdata fixture -- the repository's ADR-048 §5
// denylist excludes testdata/ from its scan, which is the sanctioned home
// for deliberately non-compliant curve material (see
// internal/pki/adr048_test.go's TestEveryTLSConfigLiteralUsesCurvePreferences
// comment for the rule).

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/pki"
)

// loadTestCertificate reads a PEM cert+key pair into a tls.Certificate.
func loadTestCertificate(t *testing.T, certPath, keyPath string) tls.Certificate {
	t.Helper()
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read %s: %v", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read %s: %v", keyPath, err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		t.Fatalf("%s did not decode as PEM", certPath)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		t.Fatalf("%s did not decode as PEM", keyPath)
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("parse %s: %v", keyPath, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		t.Fatalf("%s is not a crypto.Signer", keyPath)
	}
	return tls.Certificate{Certificate: [][]byte{certBlock.Bytes}, PrivateKey: signer}
}

// testServerIdentity builds a throwaway Ed25519 server certificate, the
// same shape pki's ServerTLSConfig tests use (the Control Plane's own
// long-lived server identity is unaffected by ADR-027/ADR-048's client-leaf
// rule).
func testServerIdentity(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "control-plane"},
		DNSNames:     []string{"control-plane.local"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatalf("self-sign server certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// dial performs a real TLS 1.3 handshake against a real server using
// clientCert as the presented client identity, and returns the handshake
// error (nil on success) -- same harness shape as internal/pki's dial.
func dial(t *testing.T, serverConfig *tls.Config, clientCert tls.Certificate) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		tlsConn := tls.Server(conn, serverConfig)
		acceptErr <- tlsConn.Handshake()
	}()

	roots := x509.NewCertPool()
	serverLeaf, _ := x509.ParseCertificate(serverConfig.Certificates[0].Certificate[0])
	roots.AddCert(serverLeaf)
	clientConfig := &tls.Config{
		RootCAs:          roots,
		Certificates:     []tls.Certificate{clientCert},
		ServerName:       "control-plane.local",
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pki.CurvePreferences(),
	}
	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer rawConn.Close()
	clientConn := tls.Client(rawConn, clientConfig)
	clientErr := clientConn.Handshake()

	serverErr := <-acceptErr
	if clientErr != nil {
		return clientErr
	}
	return serverErr
}

func testdataPath(name string) string {
	return filepath.Join("testdata", name)
}

// TestFallbackServerTLSConfigRejectsCAChainedP256ClientCertificate: the
// fallback config's RequireAndVerifyClientCert + ClientCAs verify a client
// certificate's chain but never its leaf key type, so before this
// enforcement a P-256 leaf chaining to the configured CA completed the
// handshake -- the ADR-048 §1 "accepts or verifies" prohibition. The
// fixture leaf chains to the fixture CA on purpose: chain verification
// passes, and only VerifyConnection: pki.RequireEd25519Leaf can reject it.
func TestFallbackServerTLSConfigRejectsCAChainedP256ClientCertificate(t *testing.T) {
	caPEM, err := os.ReadFile(testdataPath("fallback-ca.crt"))
	if err != nil {
		t.Fatalf("read fallback CA: %v", err)
	}
	configuration, err := fallbackServerTLSConfig(testServerIdentity(t), caPEM)
	if err != nil {
		t.Fatalf("fallbackServerTLSConfig: %v", err)
	}
	clientCert := loadTestCertificate(t,
		testdataPath("fallback-p256-leaf.crt"),
		testdataPath("fallback-p256-leaf.key"))

	if err := dial(t, configuration, clientCert); err == nil {
		t.Fatal("expected a CA-chained P-256 client certificate to be rejected (ADR-048 §1/§2: VerifyConnection must enforce an Ed25519 leaf on both server configs)")
	}
}

// TestFallbackServerTLSConfigAcceptsCAChainedEd25519ClientCertificate is
// the accept-side counterpart: a genuine Ed25519 leaf issued by the
// configured CA must still complete the handshake, so the rejection above
// is the key type, not a blanket client-cert refusal.
func TestFallbackServerTLSConfigAcceptsCAChainedEd25519ClientCertificate(t *testing.T) {
	caPEM, err := os.ReadFile(testdataPath("fallback-ca.crt"))
	if err != nil {
		t.Fatalf("read fallback CA: %v", err)
	}
	caKeyPEM, err := os.ReadFile(testdataPath("fallback-ca.key"))
	if err != nil {
		t.Fatalf("read fallback CA key: %v", err)
	}
	ca, err := pki.LoadCA(caPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}
	leafPub, leafPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	issued, err := ca.IssueLeaf("provider-ed25519", leafPub, time.Now(), pki.DefaultLeafTTL)
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	block, _ := pem.Decode([]byte(issued.CertificatePEM))
	if block == nil {
		t.Fatal("issued certificate PEM did not decode")
	}
	clientCert := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: leafPriv}

	configuration, err := fallbackServerTLSConfig(testServerIdentity(t), caPEM)
	if err != nil {
		t.Fatalf("fallbackServerTLSConfig: %v", err)
	}
	if err := dial(t, configuration, clientCert); err != nil {
		t.Fatalf("expected a CA-chained Ed25519 client certificate to complete the handshake: %v", err)
	}
}

func TestLoadFrontendReleaseCompositeKey(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	edPub := ed25519.PublicKey(key.PublicKey()[:ed25519.PublicKeySize])
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	key87, err := compositesig.GenerateKey(compositesig.Composite87)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		env     string
		ed      ed25519.PublicKey
		wantErr bool
		wantKey bool
	}{
		{"unset", "", edPub, false, false},
		{"valid", hex.EncodeToString(key.PublicKey()), edPub, false, true},
		{"without the ed25519 key", hex.EncodeToString(key.PublicKey()), nil, true, false},
		{"other ed25519 key", hex.EncodeToString(key.PublicKey()), other, true, false},
		{"not hex", "zz", edPub, true, false},
		{"wrong length", "abcd", edPub, true, false},
		{"ML-DSA-87", hex.EncodeToString(key87.PublicKey()), ed25519.PublicKey(key87.PublicKey()[:32]), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(frontendReleaseCompositePublicKeyEnv, tc.env)
			got, err := loadFrontendReleaseCompositeKey(tc.ed)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if (len(got) > 0) != tc.wantKey {
				t.Fatalf("key returned = %v, want %v", len(got) > 0, tc.wantKey)
			}
		})
	}
}

func TestRedisAwayFromLoopbackNeedsAPassword(t *testing.T) {
	for _, tc := range []struct {
		url, dev string
		wantErr  bool
	}{
		{"redis://redis:6379/0", "", true},
		{"rediss://cache.example.test:6380", "", true},
		{"redis://user@redis:6379", "", true},
		{"redis://10.0.0.4:6379", "false", true},
		{"redis://redis:6379/0", "true", false},
		{"redis://:secret@redis:6379/0", "", false},
		{"redis://127.0.0.1:6379", "", false},
		{"redis://localhost:6379", "", false},
		{"redis://[::1]:6379", "", false},
		{"unix:///run/redis.sock", "", false},
	} {
		t.Run(tc.url+" dev="+tc.dev, func(t *testing.T) {
			t.Setenv("OPENINFRA_DEV_REDIS_INSECURE", tc.dev)
			options, err := redis.ParseURL(tc.url)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkRedisAuthentication(options); (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want an error: %v", err, tc.wantErr)
			}
		})
	}
}
