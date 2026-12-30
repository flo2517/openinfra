package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCertificate(t *testing.T, key crypto.Signer) (certFile, keyFile string) {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}

func TestTheMailboxServesOnlyAnEd25519Certificate(t *testing.T) {
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeCertificate(t, ed25519Key)
	if _, err := loadTLSConfig(certFile, keyFile); err != nil {
		t.Fatalf("an Ed25519 certificate must load: %v", err)
	}
	if _, err := loadTLSConfig(certFile, ""); err == nil {
		t.Fatal("a missing --tls-key must be refused")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadTLSConfig(writeCertificate(t, rsaKey)); err == nil {
		t.Fatal("an RSA certificate must be refused: every client would refuse it")
	}
}

// LH42: the declaration route needs the background sweep, so the pair is refused at start.
func TestTheDeclarationRouteRefusesNoSweep(t *testing.T) {
	if err := checkIngressSweep(true, 0); err == nil {
		t.Error("--ingress-declarations with --sweep-secs 0 was accepted")
	}
	if err := checkIngressSweep(true, 30); err != nil {
		t.Errorf("--ingress-declarations with a sweep was refused: %v", err)
	}
	if err := checkIngressSweep(false, 0); err != nil {
		t.Errorf("no declaration route, no sweep: refused: %v", err)
	}
}
